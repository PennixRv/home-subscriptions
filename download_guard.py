"""Serve only the current, qualified native downloads; never retry via a bare route."""

import fcntl
import http.client
import json
import os
import re
import socket
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from pathlib import Path
from threading import BoundedSemaphore, Event, Thread, Timer
from time import monotonic
from urllib.parse import parse_qs, urlencode, urlsplit

import yaml

from publisher import (DOWNLOAD_ADMISSION, DOWNLOAD_DYNAMIC, DOWNLOAD_FENCE, DOWNLOAD_MAX_ADMISSION,
                       DOWNLOAD_MAX_BODY, DOWNLOAD_PROFILES, UPDATE_HOURS, digest_text, epoch_ms,
                       explicit_paths, guarded_at, parse_guarded_payload, snapshot_stamp)

HOME = Path("/publisher-state")
PORT = 8080
BACKEND = "172.30.0.2"
UPSTREAM_TIMEOUT = 8
MIN_LEAD_MINUTES = 120
TOKEN = re.compile(r"[A-Za-z0-9_-]{32}")
CLIENT = re.compile(r"[a-zA-Z0-9_-]{1,32}")
IDENTITY_HEADERS = ("User-Agent", "X-HWID", "X-Device-OS", "X-Device-Model")
RESPONSE_HEADERS = ("Content-Type", "Content-Disposition", "Profile-Update-Interval", "Profile-Title",
                    "Subscription-Userinfo", "Profile-Web-Page-Url", "Support-Url")


class Unavailable(Exception):
    """No verified download is available; no upstream body may be forwarded."""


def query(path):
    address = urlsplit(path)
    if (address.path != "/c/" or address.netloc or address.scheme or address.fragment
            or len(address.query) > 1024):
        raise ValueError("Invalid subscription request")
    values = parse_qs(address.query, keep_blank_values=True, strict_parsing=True,
                      max_num_fields=2, errors="strict")
    if set(values) - {"token", "client"} or any(len(v) != 1 for v in values.values()):
        raise ValueError("Ambiguous subscription request")
    token = values.get("token", [""])[0]
    client = values.get("client", [""])[0]
    if not TOKEN.fullmatch(token) or ("client" in values and not CLIENT.fullmatch(client)):
        raise ValueError("Invalid subscription identity")
    return token.lower(), client.lower()


def read_json(path, limit):
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise Unavailable
    return json.loads(data)


def publisher_holds_lock(home):
    with (home / DOWNLOAD_FENCE).open("rb") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        return False


def admission(home, identities, *, require_confirmed=False):
    path = home / DOWNLOAD_ADMISSION
    # The receipt is atomically replaced. Keep the identity of this specific inode.
    with path.open("rb") as source:
        stat = os.fstat(source.fileno())
        key = stat.st_dev, stat.st_ino, stat.st_mtime_ns
        raw = source.read(DOWNLOAD_MAX_ADMISSION + 1)
    if len(raw) > DOWNLOAD_MAX_ADMISSION:
        raise Unavailable
    data = json.loads(raw)
    profiles = data["profiles"]
    if (data["version"] != 1 or type(data["round"]) is not int or data["round"] <= 0
            or set(profiles) != identities
            or {p["kind"] for p in profiles.values()} != set(DOWNLOAD_PROFILES)):
        raise Unavailable
    release = read_json(home / "guarded-release.json", DOWNLOAD_MAX_ADMISSION)
    if (release["round"], release["batch"]) != (data["round"], data["batch"]):
        if require_confirmed or not publisher_holds_lock(home):
            raise Unavailable
        # Only the writer can open the provisional window for the public readback.
        pending = read_json(home / "pending-release.json", 4 * DOWNLOAD_MAX_BODY)
        if pending.get("in_flight") or pending.get("admission_round") != data["round"]:
            raise Unavailable
    return key, profiles


def projection(profile, stamp):
    wire = profile["wire"]
    if profile["stamp"] != snapshot_stamp(wire):
        raise Unavailable
    expected = guarded_at({}, wire, stamp)
    if not expected["proxies"]:
        raise Unavailable
    return expected


def verify_payload(payload, expected, static):
    actual = parse_guarded_payload(payload)
    dynamic = {key: actual.pop(key) for key in DOWNLOAD_DYNAMIC}
    if snapshot_stamp(dynamic) != snapshot_stamp(expected) or snapshot_stamp(actual) != static:
        raise Unavailable


def fetch(method, path, headers):
    deadline = monotonic() + UPSTREAM_TIMEOUT
    connection = http.client.HTTPConnection(BACKEND, 8000, timeout=UPSTREAM_TIMEOUT)
    timer = None
    try:
        connection.connect()
        sock = connection.sock
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise Unavailable
        sock.settimeout(remaining)

        def abort():
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        # Per-read socket timeouts alone do not bound a slowly streamed header.
        timer = Timer(remaining, abort)
        timer.daemon = True
        timer.start()
        connection.request(method, path, headers={**headers, "Accept-Encoding": "identity"})
        response = connection.getresponse()
        if response.status != 200:
            return response.status, {}, b""
        if (response.getheader("Content-Encoding", "identity").lower() != "identity"
                or response.getheader("Profile-Update-Interval") != str(UPDATE_HOURS)
                or response.getheader("Subscription-Userinfo") is None):
            raise Unavailable
        body = bytearray()
        while method == "GET":
            remaining = deadline - monotonic()
            if remaining <= 0 or len(body) > DOWNLOAD_MAX_BODY:
                raise Unavailable
            sock.settimeout(remaining)
            piece = response.read1(min(65536, DOWNLOAD_MAX_BODY + 1 - len(body)))
            if not piece:
                if response.length not in (None, 0):
                    raise Unavailable
                break
            body.extend(piece)
        if monotonic() > deadline:
            raise Unavailable
        result = {k: response.getheader(k) for k in RESPONSE_HEADERS if response.getheader(k) is not None}
        if any("\r" in v or "\n" in v for v in result.values()):
            raise Unavailable
        return 200, result, bytes(body)
    finally:
        if timer is not None:
            timer.cancel()
        connection.close()


def download(home, identities, method, uri, headers):
    token, client = query(uri)
    identity = digest_text(token)
    if identity not in identities:
        # Only canonical, unambiguously unmanaged links can take the existing native route.
        args = {"token": token}
        if client:
            args["client"] = client
        return 307, {"Location": "/c/?" + urlencode(args)}, b""
    if client not in ("mihomo", "clash"):
        return 400, {}, b""
    generation, profiles = admission(home, identities)
    projection(profiles[identity], epoch_ms())
    target = "/c/?" + urlencode({"token": token, "client": client})
    status, meta, payload = fetch(method, target, headers)
    if status != 200:
        return (status if status in {401, 403, 404, 429} else 503), {}, b""
    after, profiles = admission(home, identities)
    if generation != after:
        raise Unavailable
    expected = projection(profiles[identity], epoch_ms())
    if method == "GET":
        verify_payload(payload, expected, profiles[identity]["static"])
        # Parsing was bounded but can cross the last evidence deadline.
        after, profiles = admission(home, identities)
        if generation != after or expected != projection(profiles[identity], epoch_ms()):
            raise Unavailable
    return 200, meta, payload


def remaining_window(home, identities, now, lead):
    _, profiles = admission(home, identities, require_confirmed=True)
    stop = []
    for profile in profiles.values():
        wire = profile["wire"]
        if profile["stamp"] != snapshot_stamp(wire):
            raise Unavailable
        paths = explicit_paths(wire[0])
        stop.append(max(min(wire[2][hop["name"]] for hop in path) for path, _ in paths.values()))
    remaining = min(stop) - now
    pending = (home / "pending-release.json").exists()
    if remaining <= 0:
        return "expired", 0
    if remaining <= lead * 60_000:
        return ("waiting_on_transaction" if pending else "renewal_due"), remaining // 60_000
    return ("pending" if pending else "ready"), remaining // 60_000


NON_DELIVERY = (Unavailable, OSError, http.client.HTTPException, yaml.YAMLError,
                LookupError, TypeError, ValueError, AttributeError, RecursionError, OverflowError)


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(UPSTREAM_TIMEOUT)
        super().setup()

    def do_GET(self):
        peer = ip_address(self.client_address[0])
        if self.path == "/healthz" and peer.is_loopback:
            healthy = self.server.health[0] in {"ready", "pending"}
            self.respond(200 if healthy else 503, {}, b"")
            return
        if peer != self.server.peer:
            self.respond(403, {}, b"")
            return
        try:
            headers = {}
            for key in (*IDENTITY_HEADERS, "Host", "X-Forwarded-For", "X-Forwarded-Proto",
                        "X-Forwarded-Host", "X-Forwarded-Port"):
                values = self.headers.get_all(key, [])
                if len(values) > 1:
                    raise ValueError
                if values:
                    if len(values[0]) > 512 or "\n" in values[0] or "\r" in values[0]:
                        raise ValueError
                    headers[key] = values[0]
            ip_address(headers["X-Forwarded-For"])
            if headers.get("X-Forwarded-Proto") != "https":
                raise ValueError
        except (KeyError, ValueError):
            self.respond(400, {}, b"")
            return
        try:
            query(self.path)
        except ValueError:
            self.respond(400, {}, b"")
            return
        try:
            self.respond(*download(HOME, self.server.identities, self.command, self.path, headers))
        except NON_DELIVERY:
            self.respond(503, {}, b"")

    do_HEAD = do_GET

    def respond(self, status, headers, body):
        try:
            self.send_response(status)
            self.send_header("Cache-Control", "private, no-store")
            if status == 503:
                self.send_header("Retry-After", "60")
            for key, value in headers.items():
                self.send_header(key, value)
            if self.command != "HEAD":
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD" and body:
                self.wfile.write(body)
        except OSError:
            pass

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    slots = BoundedSemaphore(4)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()

    def handle_error(self, *args):
        print("Download guard: request aborted", flush=True)


def observe(server, stop):
    while not stop.is_set():
        try:
            # Leave time for the next polling tick before the maintenance threshold.
            health = remaining_window(HOME, server.identities, epoch_ms(), server.lead + 1)
        except NON_DELIVERY:
            health = ("not_confirmed_or_no_qualified_path", 0)
        if health[0] != server.health[0]:
            print(f"Download guard: {health[0]}; remaining_minutes={health[1]}", flush=True)
        server.health = health
        stop.wait(30)


def configuration():
    peer = ip_address(os.environ["DOWNLOAD_GUARD_ROUTER"])
    identities = frozenset(os.environ["DOWNLOAD_GUARD_IDENTITIES"].split(","))
    lead = int(os.environ.get("DOWNLOAD_GUARD_LEAD_MINUTES", MIN_LEAD_MINUTES))
    if (len(identities) != len(DOWNLOAD_PROFILES)
            or any(not re.fullmatch(r"[a-f0-9]{64}", x) for x in identities)
            or lead < MIN_LEAD_MINUTES):
        raise ValueError("Invalid download guard settings")
    return peer, identities, lead


def main():
    global BACKEND
    peer, identities, lead = configuration()
    backend = ip_address(os.environ.get("DOWNLOAD_GUARD_BACKEND", BACKEND))
    if backend.version != 4 or not backend.is_private or backend.is_loopback or backend.is_unspecified:
        raise ValueError("Invalid fixed private download origin")
    BACKEND = str(backend)
    if sys.argv[1:] == ["--check-pause"]:
        with (HOME / ".publish.lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            state, minutes = remaining_window(HOME, identities, epoch_ms(), lead)
        print(f"Download guard: {state}; remaining_minutes={minutes}")
        return 0 if state == "ready" else 1
    if sys.argv[1:]:
        raise ValueError("Unknown download guard argument")
    stop = Event()
    with Server(("0.0.0.0", PORT), Handler) as server:
        server.peer, server.identities, server.lead = peer, identities, lead
        server.health = ("initializing", 0)
        watcher = Thread(target=observe, args=(server, stop), daemon=True)
        watcher.start()
        try:
            server.serve_forever()
        finally:
            stop.set()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except NON_DELIVERY:
        raise SystemExit("Download guard: unavailable or invalid private settings") from None
