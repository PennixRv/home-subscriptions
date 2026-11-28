"""Network evidence for the exact effective proxies in the native inventory."""

import hashlib
import http.client
import json
import re
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import asdict, dataclass
from ipaddress import ip_address
from math import frexp
from os import dup
from socket import SHUT_RDWR, socket
from statistics import median
from threading import Event, Timer
from time import monotonic, time_ns
from urllib.parse import urlsplit

from qualification import HOUR, Observation
from source_fetch import core_tunnel

RESERVED = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"}
DOWNLOAD_BLOCK = 64 * 1024


class ProbeDeadline(TimeoutError):
    pass


class SampleWindowEnded(TimeoutError):
    pass


def epoch_ms():
    return time_ns() // 1_000_000


def explicit_paths(proxies):
    by_name = {item["name"]: item for item in proxies}
    if (len(proxies) != len(by_name) or any(
            not isinstance(name, str) or not name or name in RESERVED or "," in name
            for name in by_name)):
        raise ValueError("Invalid explicit proxy inventory")
    result = {}

    def visit(name, seen):
        if name in seen or name not in by_name:
            raise ValueError("Missing or cyclic dialer path")
        node = by_name[name]
        dialer = node.get("dialer-proxy")
        chain, parent = visit(dialer, {*seen, name}) if dialer else ([], None)
        fields = {key: value for key, value in node.items() if key not in {"name", "dialer-proxy"}}
        digest = hashlib.sha256(json.dumps([fields, parent], sort_keys=True, allow_nan=False,
                                           separators=(",", ":")).encode()).hexdigest()
        return [*chain, node], digest

    for name in by_name:
        try:
            result[name] = visit(name, set())
        except ValueError:
            # An unusable dialer path is not a candidate, even if an old sample exists.
            continue
    return result


@contextmanager
def interrupt_at(transport, deadline, expired):
    fired = Event()

    def interrupt():
        fired.set()
        with suppress(OSError):
            transport.shutdown(SHUT_RDWR)

    remaining = deadline - monotonic()
    if remaining <= 0:
        raise expired()
    timer = Timer(remaining, interrupt)
    timer.daemon = True
    timer.start()
    try:
        try:
            yield
        except (OSError, http.client.HTTPException) as exc:
            if fired.is_set():
                raise expired() from exc
            raise
    finally:
        timer.cancel()
        timer.join()
    if fired.is_set():
        raise expired()


@contextmanager
def response(url, port, timeout, tls=None, extra_headers=None, *, window_seconds=None):
    address = urlsplit(url)
    if (address.scheme != "https" or not address.hostname or address.username is not None
            or address.fragment or not 0 < timeout <= 60):
        raise ValueError("Invalid HTTPS probe")
    path = (address.path or "/") + (f"?{address.query}" if address.query else "")
    conn = http.client.HTTPSConnection("127.0.0.1" if port else address.hostname,
                                       port or address.port, timeout=timeout, context=tls)
    if port:
        conn.set_tunnel(address.hostname, address.port or 443)
    deadline = monotonic() + timeout
    with ExitStack() as stack:
        stack.callback(conn.close)
        try:
            conn.connect()
        except TimeoutError as exc:
            raise ProbeDeadline() from exc
        # http.client can close its socket reference as soon as it sees Connection: close.
        transport = stack.enter_context(socket(fileno=dup(conn.sock.fileno())))
        if window_seconds is not None:
            conn.sock.settimeout(max(timeout, window_seconds + 1))
        with interrupt_at(transport, deadline, ProbeDeadline):
            conn.request("GET", path, headers={"Host": address.netloc, "Accept-Encoding": "identity",
                                               "Cache-Control": "no-cache", **(extra_headers or {})})
            received = stack.enter_context(conn.getresponse())
        if window_seconds is None:
            with interrupt_at(transport, deadline, ProbeDeadline):
                yield received
        else:
            with interrupt_at(transport, monotonic() + window_seconds, SampleWindowEnded):
                yield received


def small_probe(url, port, timeout):
    start = monotonic()
    with response(url, port, timeout) as message:
        return message.status, monotonic() - start


def exit_probe(targets, port, timeout):
    """Require both HTTPS reflectors to observe the same public exit and country."""
    opinions = []
    for format, keys in (("trace", ("ip", "loc")), ("json", ("ip", "country_code"))):
        try:
            with response(targets[format], port, timeout) as message:
                body = message.read(8193)
                if message.status != 200 or len(body) > 8192:
                    return None
            if format == "trace":
                pairs = [line.split("=", 1) for line in body.decode().splitlines() if "=" in line]
                data = dict(pairs)
                if any(sum(k == key for k, _ in pairs) != 1 for key in keys):
                    return None
            else:
                data = json.loads(body)
                if not isinstance(data, dict) or data.get("success") is not True:
                    return None
            ip, country = (data[key] for key in keys)
            if not isinstance(ip, str) or not isinstance(country, str):
                return None
            ip = ip_address(ip)
            if not ip.is_global or ip.is_multicast or not re.fullmatch(r"[A-Z]{2}", country):
                return None
            opinions.append((str(ip), country))
        except (ValueError, KeyError, OSError, http.client.HTTPException):
            return None
    return opinions[0] if opinions[0] == opinions[1] else None


@dataclass(frozen=True)
class Throughput:
    payload_bytes: int
    duration: float
    valid: bool
    reason: str = ""


def validate_download(size, digest, timeout, minimum_seconds, window_seconds, block_sha256, minimum_bytes):
    def sha256(text):
        return isinstance(text, str) and re.fullmatch(r"[a-f0-9]{64}", text)

    if type(size) is not int or not 0 < size <= 128 * 1024 * 1024 or not 0 < timeout <= 60:
        raise ValueError("Invalid download sample contract")
    if window_seconds is None:
        if (not sha256(digest) or minimum_seconds is None or not 0 < minimum_seconds < timeout
                or block_sha256 is not None or minimum_bytes is not None):
            raise ValueError("Invalid fixed-size download sample contract")
    elif (digest is not None or minimum_seconds is not None or not 0 < window_seconds <= 30
          or size % DOWNLOAD_BLOCK or type(minimum_bytes) is not int
          or not DOWNLOAD_BLOCK <= minimum_bytes <= size - DOWNLOAD_BLOCK or minimum_bytes % DOWNLOAD_BLOCK
          or not isinstance(block_sha256, (list, tuple)) or len(block_sha256) != size // DOWNLOAD_BLOCK
          or not all(sha256(block) for block in block_sha256)):
        raise ValueError("Invalid download sample contract")


def measure_download(url, port, timeout, size, digest=None, minimum_seconds=None, tls=None, *,
                     file_size=None, window_seconds=None, block_sha256=None, minimum_bytes=None):
    """Compare only payload authenticated within the declared measurement contract."""
    validate_download(size, digest, timeout, minimum_seconds, window_seconds, block_sha256, minimum_bytes)
    if file_size is not None and (type(file_size) is not int or file_size < size):
        raise ValueError("Invalid download object size")
    expected_range = f"bytes 0-{size - 1}/{file_size}" if file_size else None
    headers = {"Range": f"bytes=0-{size - 1}"} if expected_range else {}
    options = {"window_seconds": window_seconds} if window_seconds is not None else {}
    start = None
    actual = verified = 0
    reason = ""
    try:
        with response(url, port, timeout, tls, headers, **options) as message:
            if (message.status != (206 if expected_range else 200) or message.length != size or
                    message.getheader("Content-Range") != expected_range or
                    message.getheader("Content-Encoding", "identity").lower() != "identity" or
                    message.getheader("Transfer-Encoding")):
                reason = "unexpected_response"
                return Throughput(0, 0.0, False, reason)
            start = monotonic()
            body_deadline = start + window_seconds if window_seconds is not None else None
            hasher = hashlib.sha256()
            while actual < size:
                limit = DOWNLOAD_BLOCK - actual % DOWNLOAD_BLOCK if block_sha256 else DOWNLOAD_BLOCK
                data = message.read1(min(limit, size - actual))
                if body_deadline is not None and monotonic() >= body_deadline:
                    raise SampleWindowEnded()
                if not data:
                    break
                hasher.update(data)
                actual += len(data)
                if block_sha256 and actual % DOWNLOAD_BLOCK == 0:
                    if hasher.hexdigest() != block_sha256[verified // DOWNLOAD_BLOCK]:
                        reason = "wrong_payload"
                        break
                    verified = actual
                    hasher = hashlib.sha256()
            if not block_sha256:
                duration = monotonic() - start
                reason = ("incomplete_payload" if actual != size
                          else "wrong_payload" if hasher.hexdigest() != digest
                          else "measurement_window_too_short" if duration < minimum_seconds else "")
                return Throughput(actual, duration, not reason, reason)
    except SampleWindowEnded:
        if not reason and verified < size:
            reason = "window_completed" if verified >= minimum_bytes else "measurement_bytes_too_small"
            return Throughput(verified, window_seconds, reason == "window_completed", reason)
    except (OSError, http.client.HTTPException) as exc:
        reason = ("response_timeout" if start is None and isinstance(exc, TimeoutError)
                  else "response_failure" if start is None else "transport_failure")
    if not reason:
        reason = "byte_cap_reached" if verified == size else "incomplete_payload"
    return Throughput(verified if block_sha256 else actual, 0.0 if start is None else monotonic() - start,
                      False, reason)


def health_probe(targets, port, timeout):
    """Return actual reachability only where a known response was verified."""
    results = []
    for target in targets:
        try:
            status, duration = small_probe(target, port, timeout)
        except (OSError, http.client.HTTPException):
            results.append(("failed", None))
        else:
            results.append(("success" if status == 204 else "unknown", duration))
    if any(state == "success" for state, _ in results):
        if results[0][0] != "success":
            return "success", None
        samples = [results[0][1]]
        for _ in range(2):
            try:
                status, duration = small_probe(targets[0], port, timeout)
            except (OSError, http.client.HTTPException):
                break
            if status != 204:
                break
            samples.append(duration)
        return "success", median(samples)
    return ("failed" if results and all(state == "failed" for state, _ in results) else "unknown"), None


def collect_node(name, path, identity, settings, started):
    """One ephemeral loopback listener per effective route, with no fallback."""
    with core_tunnel({"proxies": path, "rules": [f"MATCH,{name}"],
                      "ipv6": False, "hosts": {}}) as port:
        health, latency = health_probe(settings["health"], port, settings["timeout"])
        observations = [Observation(identity, "health", started, epoch_ms(), health)]
        if health == "success" and "exit" in settings:
            result = exit_probe(settings["exit"], port, settings["timeout"])
            ip, country = result or (None, None)
            observations.append(Observation(identity, "exit", started, epoch_ms(),
                                            "success" if result else "unknown", country, ip))
        return observations, latency


def controlled_targets(settings):
    active = []
    for url in settings["health"]:
        try:
            if small_probe(url, None, settings["timeout"])[0] == 204:
                active.append(url)
        except (OSError, http.client.HTTPException):
            pass
    return active


def collect_round(proxies, settings, prior):
    """Keep positive observations; declare negatives only with full controls."""
    paths = explicit_paths(proxies)
    started = epoch_ms()
    ended = started
    record = {"version": 1, "round": started, "outage": True,
              "records": [item for item in prior.get("records", [])
                          if item["metric"] == "health" and started - 24 * HOUR <= item["observed_at"] <= started],
              "speed": {key: value for key, value in prior.get("speed", {}).items()
                        if started - 48 * HOUR <= value["observed_at"] <= started}}
    speed = settings.get("speed")
    if speed and speed.get("window_seconds"):
        for sample in record["speed"].values():
            if sample.get("reason") == "byte_cap_reached" and not sample.get("lower_rate"):
                sample["lower_rate"] = sample["payload_bytes"] / speed["window_seconds"]
    first = []
    latencies = {}
    before = controlled_targets(settings)
    if before:
        active_settings = {**settings, "health": before}

        def one(item):
            name, (path, identity) = item
            try:
                return name, collect_node(name, path, identity, active_settings, started)
            except (RuntimeError, OSError, http.client.HTTPException):
                return name, ([Observation(identity, "health", started, epoch_ms(), "unknown")], None)

        with ThreadPoolExecutor(max_workers=settings["concurrency"]) as executor:
            for name, (observations, latency) in executor.map(one, sorted(paths.items())):
                first.extend(observations)
                if latency is not None:
                    latencies[name] = latency
        ended = epoch_ms()
    if not first:
        return record
    after = controlled_targets(settings)
    complete = before == after == settings["health"]
    if not complete:
        first = [Observation(item.identity, item.metric, item.round_started, item.observed_at, "unknown")
                 if item.result == "failed" else item for item in first]
    reachable = {item.identity for item in first if item.metric == "health" and item.result == "success"}
    if not reachable and all(item.result != "failed" for item in first):
        return record
    record["outage"] = not complete
    record["records"].extend(asdict(item) for item in first)
    if speed and reachable:
        sample_speed(paths, reachable, speed, record["speed"])
    record["latencies"] = {paths[name][1]: value for name, value in latencies.items()
                           if before[0] == settings["health"][0]}
    record["census_completed"] = ended
    return record


def sample_speed(paths, reachable, settings, previous):
    # Rotate attempts independently of whether they produced an eligible result.
    by_identity = {identity: (name, path) for name, (path, identity) in sorted(paths.items())
                   if identity in reachable}
    order = sorted(by_identity, key=lambda identity: (
        previous.get(identity, {}).get("observed_at", 0),
        previous.get(identity, {}).get("valid_at", 0), identity,
    ))
    budget = settings["budget"] // settings["size"]
    sources = [settings, *settings.get("backups", ())]
    selected = order[:min(settings["count"], budget)]
    reserve = max(1, budget // 5) if budget > 1 and len(sources) > 1 else 0
    primary = selected[:max(0, budget - reserve)]
    attempts = {}

    def measure(identity, source, *, size=None, block_sha256=None):
        name, path = by_identity[identity]
        try:
            with core_tunnel({"proxies": path, "rules": [f"MATCH,{name}"], "ipv6": False}) as port:
                return measure_download(source["url"], port, settings["timeout"], size or settings["size"],
                                        source.get("sha256"), settings.get("minimum_seconds"),
                                        window_seconds=settings.get("window_seconds"),
                                        minimum_bytes=settings.get("minimum_bytes"),
                                        block_sha256=block_sha256 or source.get("block_sha256"),
                                        file_size=source.get("file_size"))
        except (RuntimeError, OSError, http.client.HTTPException):
            return Throughput(0, 0.0, False, "transport_failure")

    retested = set()
    for target, source in enumerate(sources):
        if target == 0:
            queue = primary
        else:
            queue = [identity for identity in selected if not attempts.get(identity) or
                     (not attempts[identity][-1][1].valid and attempts[identity][-1][1].reason not in
                      {"measurement_window_too_short", "byte_cap_reached"})]
            # Keep a backup sample on a healthy route even when the main source succeeds everywhere.
            if not queue and target == 1 and primary:
                queue = [primary[-1]]
        for identity in queue:
            if budget == 0:
                break
            history = attempts.setdefault(identity, [])
            budget -= 1
            result = measure(identity, source)
            if not history or not history[-1][1].valid or result.valid:
                history.append((target, result, epoch_ms()))
        larger = settings.get("retest_block_sha256")
        if target == 0 and larger:
            size = len(larger) * DOWNLOAD_BLOCK
            cost = (size + settings["size"] - 1) // settings["size"]
            capped = [identity for identity in primary if attempts[identity][-1][1].reason == "byte_cap_reached"]
            if capped and budget >= cost + bool(reserve):
                identity = min(capped, key=lambda item: (previous.get(item, {}).get("cap_retested_at", 0), item))
                budget -= cost
                expanded = measure(identity, source, size=size, block_sha256=larger)
                retested.add(identity)
                if expanded.valid or expanded.reason == "byte_cap_reached":
                    attempts[identity].append((target, expanded, epoch_ms()))

    for identity, history in attempts.items():
        target, result, observed = history[-1]
        before = previous.get(identity, {})
        comparable = (before.get("target", 0) == target
                      and 0 <= observed - before.get("valid_at", 0) < 48 * HOUR)
        previous_band = before.get("band") if comparable else None
        prior_rate = before.get("valid_rate") if comparable else None
        rate = result.payload_bytes / result.duration if result.valid else None
        # A dip lowers the selection band immediately; a rise needs two comparable samples.
        band = speed_band(min(rate, prior_rate or rate), previous_band) if rate else previous_band
        lower = (result.payload_bytes / settings["window_seconds"]
                 if result.reason == "byte_cap_reached" else None)
        previous[identity] = {**asdict(result), "observed_at": observed, "target": target,
                              "valid_at": observed if result.valid else before.get("valid_at", 0) if comparable else 0,
                              "valid_rate": rate or prior_rate, "band": band, "lower_rate": lower,
                              "cap_retested_at": observed if identity in retested else before.get("cap_retested_at", 0),
                              "attempts": [sample.reason for _, sample, _ in history]}


def speed_band(rate, previous=None):
    # Coarse fixed bands do not turn small measurement fluctuations into switches.
    if previous is not None and 0.9 * 2**(previous - 1) <= rate < 1.1 * 2**previous:
        return previous
    return frexp(rate)[1]


def validate_settings(settings):
    def url(value, label):
        address = urlsplit(value)
        if address.scheme != "https" or not address.hostname or address.username or address.fragment:
            raise ValueError(f"Invalid {label} HTTPS endpoint")
        return address.hostname

    if not isinstance(settings, dict) or not {"health", "timeout", "concurrency"} <= set(settings):
        raise ValueError("Missing health probe settings")
    if set(settings) - {"health", "timeout", "concurrency", "exit", "speed"}:
        raise ValueError("Unknown probe settings")
    if (type(settings["concurrency"]) is not int or not 1 <= settings["concurrency"] <= 12
            or not 1 <= settings["timeout"] <= 30):
        raise ValueError("Invalid probe limits")
    if len(settings["health"]) != 2 or len({url(x, "health") for x in settings["health"]}) != 2:
        raise ValueError("Health controls require two independent hosts")
    if "exit" in settings:
        targets = settings["exit"]
        if (not isinstance(targets, dict) or set(targets) != {"trace", "json"}
                or any(not isinstance(target, str) for target in targets.values())
                or len({url(x, "exit") for x in targets.values()}) != 2):
            raise ValueError("Exit evidence requires two independent HTTPS hosts")
    if "speed" in settings:
        speed = settings["speed"]
        if (type(speed["budget"]) is not int or not speed["size"] <= speed["budget"] <= 4 * 1024 ** 3
                or type(speed["count"]) is not int or not 1 <= speed["count"] <= 120):
            raise ValueError("Invalid bounded throughput budget")
        backups = speed.get("backups", [])
        if (not isinstance(backups, list) or len(backups) > 2 or any(
                not isinstance(source, dict) or set(source) - {"url", "sha256", "file_size", "block_sha256"}
                for source in backups)):
            raise ValueError("Invalid backup download sources")
        hosts = set()
        for source in [speed, *backups]:
            host = url(source["url"], "download")
            if host in hosts:
                raise ValueError("Download sources require independent hosts")
            hosts.add(host)
            validate_download(speed["size"], source.get("sha256"), speed["timeout"], speed.get("minimum_seconds"),
                              speed.get("window_seconds"), source.get("block_sha256"), speed.get("minimum_bytes"))
            if "file_size" in source and (type(source["file_size"]) is not int or source["file_size"] < speed["size"]):
                raise ValueError("Invalid download object size")
        larger = speed.get("retest_block_sha256")
        if larger is not None:
            if not isinstance(larger, list):
                raise ValueError("Invalid download retest digest list")
            size = len(larger) * DOWNLOAD_BLOCK
            if (not speed.get("window_seconds") or not speed["size"] < size <= speed.get("file_size", 0)
                    or larger[:len(speed["block_sha256"])] != speed["block_sha256"]):
                raise ValueError("Retest must extend the verified primary object")
            validate_download(size, None, speed["timeout"], None, speed["window_seconds"], larger,
                              speed["minimum_bytes"])
    return settings
