"""Exercise the actual Compose file exchange using synthetic, private inputs."""

import fcntl
import json
import os
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

PROBE = r"""
from contextlib import closing
from dataclasses import asdict
import fcntl
import http.client
from pathlib import Path
import socket
import sqlite3
from tempfile import TemporaryDirectory
from source_fetch import download_source, source_tunnel
from validation import GEO, check_core
import publisher
from qualification import HOUR, Observation
from node_probe import explicit_paths

path = Path("/app-data/db/sublink.db")
with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
    assert db.execute("SELECT value FROM probe").fetchone() == ("committed to WAL",)
try:
    Path("/app-data/template/forbidden").touch()
except OSError:
    pass
else:
    raise AssertionError("Publisher can write the template mount")
with Path("/rule-state/.publish.lock").open("rb") as lock:
    try:
        fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        pass
    else:
        raise AssertionError("Publisher did not see the host rule writer lock")

with TemporaryDirectory(dir="/validation", prefix="run-") as work:
    run = Path(work)
    for name in GEO.values():
        (run / name).write_bytes(b"unused synthetic fixture")
    check_core(run, "openclash", "preflight", b"mode: rule\nrules:\n  - MATCH,DIRECT\n")
    try:
        check_core(run, "flclash", "native", b"mode: rule\nrules:\n  - MATCH,missing-group\n")
    except RuntimeError as error:
        assert str(error) == "Offline Mihomo validation failed or result did not match inputs"
    else:
        raise AssertionError("Mihomo accepted an unknown policy group")
    now = 6 * HOUR
    nodes = [{"name": f"{source}|US|1", "type": "ss", "server": f"192.0.2.{i}",
              "port": 443, "cipher": "aes-128-gcm", "password": "synthetic"}
             for i, source in enumerate(("D", "L"), 1)]
    identities = [row[1] for row in explicit_paths(nodes).values()]
    records = [asdict(Observation(identity, metric, now, now, "success", "US",
                                 "1.1.1.1" if metric == "exit" else None))
               for identity in identities for metric in ("health", "exit", "openai", "claude", "gemini")]
    state = {"outage": False, "round": now, "records": records, "ipv4_verified": dict.fromkeys(identities, now),
             "speed": {identity: {"observed_at": now, "payload_bytes": 4_194_304,
                                  "duration": 1.0, "valid": True, "target": i}
                       for i, identity in enumerate(identities)}}
    targets = {*publisher.AI, publisher.TELEGRAM_GROUP, publisher.DOWNLOAD_GROUP,
               "💳 支付", "🎬 媒体", "🎮 游戏", "🐟 漏网之鱼", "💬 即时通讯", "🤖 其他 AI"}
    bundle = {"rule-providers": {},
              "rules": [f"DOMAIN,fixture-{i}.test,{name}" for i, name in enumerate(sorted(targets))]
                       + [f"MATCH,{publisher.DEFAULT}"]}
    publisher.ROOT_DNS = dict.fromkeys(publisher.DOWNLOAD_PROFILES, {})
    for kind, (raw, wire) in publisher.guarded_pair(
            bundle, nodes, state, "example.test", "https://geo.example.test", now).items():
        check_core(run, kind, "source-pools", publisher.dump_profile(publisher.guarded_at(raw, wire, now)).encode())
        check_core(run, kind, "expired-pools", publisher.dump_profile(
            publisher.guarded_at(raw, wire, now + 12 * HOUR)).encode())
print("Compose validator: accepted the valid profile and rejected an invalid group")
print("Compose validator: accepted three source/band profiles and their expired reject graphs")

with socket.socket() as forbidden, socket.socket() as failed_proxy:
    forbidden.bind(("127.0.0.1", 0))
    forbidden.listen()
    forbidden.settimeout(0.2)
    failed_proxy.bind(("127.0.0.1", 0))
    link = f"vless://12345678-1234-1234-1234-123456789abc@127.0.0.1:{failed_proxy.getsockname()[1]}#fixture"
    url = f"https://127.0.0.1:{forbidden.getsockname()[1]}/should-not-connect"
    with source_tunnel(link) as port:
        try:
            download_source(url, "", "[]", port)
        except (OSError, http.client.HTTPException):
            pass
        else:
            raise AssertionError("An unavailable source proxy accepted the request")
    try:
        forbidden.accept()[0].close()
    except TimeoutError:
        pass
    else:
        raise AssertionError("Source request fell back to a direct connection")
print("Compose publisher: unavailable source proxy did not fall back to direct")
"""


def main():
    base = Path(__file__).resolve().parent
    with TemporaryDirectory(prefix="subscriptions-smoke-") as temporary:
        root = Path(temporary)
        settings = {name: str(root / name.lower()) for name in (
            "SUBLINK_DB", "SUBLINK_TEMPLATES", "SUBLINK_LOGS", "RULES_STATE",
            "PUBLISHER_STATE", "VALIDATION_SPOOL",
        )}
        for directory in settings.values():
            Path(directory).mkdir(mode=0o700)
        settings.update(
            PUBLISHER_CONFIG=str(base / "publisher.example.json"),
            PUBLISHER_KEY=str(root / "synthetic.key"), SUBLINK_ADMIN_PASSWORD="fixture-do-not-use",
            PUBLISHER_USER=f"{os.getuid()}:{os.getgid()}", PUBLISH_SCHEDULE_ENABLED="0",
            SUBSCRIPTIONS_IMAGE=os.environ.get("SUBSCRIPTIONS_IMAGE", "home-subscriptions:local"),
        )
        Path(settings["PUBLISHER_KEY"]).write_text("synthetic fixture\n")
        command = ["docker", "compose", "-f", str(base / "compose.yaml"), "-p", f"subsmoke-{uuid4().hex}"]
        env = os.environ | settings

        def compose(*arguments, **options):
            return subprocess.run([*command, *arguments], env=env, timeout=180, check=True, **options)

        compose("config", "-q")
        config = json.loads(compose("--profile", "download-guard", "config", "--format", "json",
                                    text=True, capture_output=True).stdout)
        guard = config["services"]["download-guard"]
        assert guard["read_only"] and guard["image"] == settings["SUBSCRIPTIONS_IMAGE"]
        (state_mount,) = guard["volumes"]
        assert state_mount["target"] == "/publisher-state" and state_mount["read_only"]
        assert state_mount["source"] == settings["PUBLISHER_STATE"]
        ingress_env = env | {
            "SUBSCRIPTION_HOST": "subscriptions.example.org",
            "RULES_HOST": "rules.example.org",
            "PUBLISHER_INGRESS_IP": "192.0.2.1",
        }
        ingress = json.loads(subprocess.check_output(
            [*command, "-f", str(base / "compose.ingress.yaml"), "--profile", "download-guard",
             "config", "--format", "json"], env=ingress_env, text=True, timeout=30,
        ))
        hosts = ingress["services"]["publisher"].pop("extra_hosts")
        assert set(hosts) == {"subscriptions.example.org=192.0.2.1", "rules.example.org=192.0.2.1"}
        assert ingress == config
        path = Path(settings["SUBLINK_DB"]) / "sublink.db"
        with closing(sqlite3.connect(path)) as live, Path(settings["RULES_STATE"], ".publish.lock").open("w") as lock:
            live.execute("PRAGMA journal_mode=WAL")
            live.execute("CREATE TABLE probe(value)")
            live.execute("INSERT INTO probe VALUES ('committed to WAL')")
            live.commit()
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                compose("up", "-d", "--no-deps", "--pull", "never", "validator")
                identity = compose("ps", "-q", "validator", capture_output=True, text=True).stdout.strip()
                mode = subprocess.check_output(
                    ["docker", "inspect", "-f", "{{.HostConfig.NetworkMode}}", identity], text=True, timeout=15,
                ).strip()
                assert mode == "none"
                compose("run", "--rm", "--no-deps", "-T", "publisher", "python3", "-", input=PROBE, text=True)
            finally:
                compose("down", "--remove-orphans")


if __name__ == "__main__":
    main()
