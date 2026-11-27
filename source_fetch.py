import base64
import http.client
import json
import socket
import subprocess
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.parse import urlsplit

MAX_SOURCE_BYTES = 10 * 1024 * 1024


def owns_listener(pid, port):
    """Do not attribute another process's loopback listener to this proxy."""
    proc = Path("/proc") / str(pid)
    address = f"0100007F:{port:04X}"
    try:
        listeners = {f"socket:[{fields[9]}]" for line in (proc / "net/tcp").read_text().splitlines()[1:]
                     if (fields := line.split())[1] == address and fields[3] == "0A"}
        for fd in (proc / "fd").iterdir():
            try:
                if str(fd.readlink()) in listeners:
                    return True
            except FileNotFoundError:
                continue
    except FileNotFoundError:
        pass
    return False


@contextmanager
def source_tunnel(link):
    if (urlsplit(link).scheme not in {"vless", "vmess", "ss", "trojan", "hysteria2", "hy2", "tuic"}
            or any(char.isspace() for char in link)):
        raise ValueError("Unsupported explicit source proxy")
    with core_tunnel({
        "proxy-providers": {"source": {"type": "file", "path": "./proxy.txt"}},
        "proxy-groups": [{"name": "source-only", "type": "select",
                          "use": ["source"], "empty-fallback": "REJECT"}],
        "rules": ["MATCH,source-only"],
    }, provider_link=link) as port:
        yield port


@contextmanager
def core_tunnel(config, provider_link=None):
    with TemporaryDirectory(prefix="mihomo-path-") as temporary:
        root = Path(temporary)
        if provider_link is not None:
            (root / "proxy.txt").write_bytes(base64.b64encode(provider_link.encode()))
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        path = root / "core.json"
        path.write_text(json.dumps({
            "mixed-port": port, "bind-address": "127.0.0.1", "allow-lan": False,
            "mode": "rule", "log-level": "silent", **config,
        }, ensure_ascii=False))
        with subprocess.Popen(["mihomo-source", "-d", temporary, "-f", path],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as core:
            try:
                deadline = monotonic() + 5
                while core.poll() is None and monotonic() < deadline:
                    if owns_listener(core.pid, port):
                        break
                    sleep(0.1)
                else:
                    raise RuntimeError("Source proxy did not start")
                yield port
            finally:
                if core.poll() is None:
                    core.terminate()
                try:
                    core.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    core.kill()
                    core.wait()


def download_source(url, user_agent, custom_headers, port=None):
    target = urlsplit(url)
    if target.scheme != "https" or not target.hostname or target.username is not None or target.fragment:
        raise ValueError("Expected an HTTPS source URL without userinfo or fragment")
    path = (target.path or "/") + (f"?{target.query}" if target.query else "")
    connection = (http.client.HTTPSConnection("127.0.0.1", port, timeout=20) if port is not None
                  else http.client.HTTPSConnection(target.hostname, target.port, timeout=20))
    try:
        if port is not None:
            connection.set_tunnel(target.hostname, target.port or 443)
        connection.putrequest("GET", path, skip_host=True)
        connection.putheader("Host", target.netloc)
        connection.putheader("User-Agent", (user_agent or "").strip() or "clash.meta")
        for header in json.loads(custom_headers or "[]"):
            key, value = header["key"], header["value"]
            if not key or key.lower() == "user-agent":
                continue
            if key.lower() in {"host", "proxy-authorization", "connection", "transfer-encoding", "content-length"}:
                raise ValueError("Unsupported custom source transport header")
            connection.putheader(key, value)
        connection.endheaders()
        with connection.getresponse() as response:
            if response.status != 200:
                raise ValueError("Unexpected source status")
            data = response.read(MAX_SOURCE_BYTES + 1)
            if len(data) > MAX_SOURCE_BYTES:
                raise ValueError("Source payload exceeded limit")
            return data
    finally:
        connection.close()
