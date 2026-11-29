"""Synthetic TLS and chained CONNECT probe test; run in a network-none container."""

import hashlib
import os
import select
import socket
import socketserver
import ssl
import sys
from contextlib import ExitStack, suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from time import sleep

from node_probe import DOWNLOAD_BLOCK, collect_round, explicit_paths, measure_download
from qualification import Observation, qualified_deadlines

PAYLOAD = b"recognizable test data\n" * 1024
BLOCK = b"A" * DOWNLOAD_BLOCK
BLOCKS = 8


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        if self.path == "/health":
            self.send_response(204)
            self.end_headers()
            return
        if self.path.startswith("/timed/"):
            mode = self.path.removeprefix("/timed/")
            with suppress(OSError):
                if mode == "headers":
                    sleep(0.4)
                self.send_response(200)
                self.send_header("Content-Length", str(BLOCKS * len(BLOCK)))
                self.send_header("Connection", "close")
                self.end_headers()
                if mode == "idle":
                    sleep(0.8)
                    return
                if mode in {"cut", "corrupt"}:
                    self.wfile.write(BLOCK)
                    if mode == "corrupt":
                        self.wfile.write(b"B" * len(BLOCK))
                    return
                for offset in range(0, BLOCKS * len(BLOCK), 8192):
                    self.wfile.write(BLOCK[:8192])
                    if mode == "paced":
                        sleep(0.025)
            return
        content = PAYLOAD if self.path == "/sample" else None
        if content is None:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        for offset in range(0, len(content), 4096):
            self.wfile.write(content[offset:offset + 4096])
            if self.path == "/sample":
                sleep(0.025)


class FixtureProxy(socketserver.StreamRequestHandler):
    # The relay reads the socket directly after CONNECT; do not prefetch tunneled bytes.
    rbufsize = 0

    def handle(self):
        request = self.rfile.readline(4096).split()
        if not request:
            return
        while self.rfile.readline(4096) not in {b"\r\n", b""}:
            pass
        target = request[1].decode()
        if request[0] != b"CONNECT" or target not in self.server.targets:
            self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        self.server.targets[target] += 1
        with socket.create_connection(("127.0.0.1", int(target.rsplit(":", 1)[-1])), 2) as peer:
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            peers = {self.connection: peer, peer: self.connection}
            while active := select.select(list(peers), [], [], 2)[0]:
                for ready in active:
                    data = ready.recv(65536)
                    if not data:
                        return
                    peers[ready].sendall(data)


def main(cert, key):
    os.environ["SSL_CERT_FILE"] = cert
    with ExitStack() as stack:
        def start(server):
            stack.callback(server.server_close)
            stack.callback(server.shutdown)
            Thread(target=server.serve_forever, daemon=True).start()
            return server.server_address[1]

        origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        origin.socket = tls.wrap_socket(origin.socket, server_side=True)
        origin_port = start(origin)
        second = socketserver.ThreadingTCPServer(("127.0.0.1", 0), FixtureProxy)
        second.targets = {f"{host}:{origin_port}": 0 for host in ("127.0.0.1", "localhost")}
        port = start(second)
        first = socketserver.ThreadingTCPServer(("127.0.0.1", 0), FixtureProxy)
        first.targets = {f"127.0.0.1:{port}": 0, **second.targets}
        first_port = start(first)
        working = "🌐 链式"
        nodes = [
            {"name": "front", "server": "localhost", "port": first_port, "type": "http"},
            {"name": working, "server": "127.0.0.1", "port": port, "type": "http",
             "dialer-proxy": "front"},
            {"name": "invalid", "server": "127.0.0.1", "port": port, "type": "http",
             "dialer-proxy": "unlisted"},
            {"name": "v6-only", "server": "::1", "port": port, "type": "http"},
        ]
        base = f"https://127.0.0.1:{origin_port}"
        settings = {"health": [base + "/health", f"https://localhost:{origin_port}/health"],
                    "timeout": 2, "concurrency": 2,
                    "speed": {"url": base + "/sample", "size": len(PAYLOAD), "budget": 2 * len(PAYLOAD),
                              "sha256": hashlib.sha256(PAYLOAD).hexdigest(), "count": 2,
                              "timeout": 3, "minimum_seconds": 0.07}}
        result = collect_round(nodes, settings, {})
        ordinary, _, _ = qualified_deadlines(
            {name: identity for name, (_, identity) in explicit_paths(nodes).items()},
            [Observation(**item) for item in result["records"]], result["census_completed"],
        )
        assert not result["outage"] and set(ordinary) == {"front", working}, (result["outage"], ordinary)
        assert result["entry_counts"]["ipv6_only_literal"] == 1
        assert set(result["ipv4_verified"]) == {explicit_paths(nodes)[name][1] for name in ordinary}
        assert sum(row["valid"] for row in result["speed"].values()) == 2
        assert sum(first.targets.values()) >= 3 and sum(second.targets.values()) >= 3
        timed = {"size": BLOCKS * len(BLOCK), "window_seconds": 0.55, "minimum_bytes": len(BLOCK),
                 "block_sha256": [hashlib.sha256(BLOCK).hexdigest()] * BLOCKS}
        settings["speed"] = timed | {"url": base + "/timed/paced", "budget": 2 * timed["size"],
                                     "count": 2, "timeout": 2}
        observed = collect_round(nodes, settings, {})
        assert len(observed["speed"]) == 2
        for sample in observed["speed"].values():
            assert sample["valid"] and sample["reason"] == "window_completed", sample
            assert len(BLOCK) <= sample["payload_bytes"] < timed["size"] and sample["duration"] == 0.55, sample
        for mode, reason, verified in (
                ("cut", "incomplete_payload", len(BLOCK)),
                ("corrupt", "wrong_payload", len(BLOCK)),
                ("fast", "byte_cap_reached", timed["size"]),
                ("idle", "measurement_bytes_too_small", 0),
                ("headers", "response_timeout", 0)):
            result = measure_download(base + f"/timed/{mode}", None, 0.2, **timed)
            assert not result.valid and result.reason == reason and result.payload_bytes == verified, result
        print("Exact-path smoke: chained TLS, truthful cutoff, early EOF, corrupt data, byte cap and header timeout")


if __name__ == "__main__":
    main(*sys.argv[1:])
