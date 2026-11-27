"""Run at :05 and :35 Shanghai time; never replay a backlog of slots."""

import fcntl
import json
import os
import signal
from datetime import datetime, timedelta
from pathlib import Path
from threading import Event
from zoneinfo import ZoneInfo

import publisher
from state import write_state

ZONE = ZoneInfo("Asia/Shanghai")


def due_slot(now):
    local = now.astimezone(ZONE).replace(second=0, microsecond=0)
    if local.minute >= 35:
        return local.replace(minute=35)
    if local.minute >= 5:
        return local.replace(minute=5)
    return (local - timedelta(hours=1)).replace(minute=35)


def attempt(slot, home, publish):
    marker = home / ".scheduled-slot.json"
    with (home / ".publish.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        if marker.exists():
            prior = json.loads(marker.read_bytes())
            if prior["slot"] >= slot:
                return
        if (home / "pending-release.json").exists():
            # A manual recovery decides completion; do not consume another slot meanwhile.
            return
        write_state(marker, {"slot": slot, "status": "started"})
        try:
            publish()
        except Exception as error:  # noqa: BLE001 - record failed slot and redact external errors
            write_state(marker, {"slot": slot, "status": "failed"})
            message = str(error) if type(error) is RuntimeError else type(error).__name__
            print(f"Scheduled publication stopped: {message}", flush=True)
        else:
            write_state(marker, {"slot": slot, "status": "verified"})


def main():
    os.umask(0o077)
    stop = Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    enabled = os.environ.get("PUBLISH_SCHEDULE_ENABLED", "0")
    if enabled not in {"0", "1"}:
        raise SystemExit("Invalid PUBLISH_SCHEDULE_ENABLED")
    if enabled == "0":
        stop.wait()
        return
    args = publisher.load_configuration(Path("/run/publisher/config.json"))

    def publish():
        key = Path("/run/publisher/maintenance.key").read_text().strip()
        if not key:
            raise RuntimeError("Maintenance key is empty")
        publisher.run(args, key)

    while not stop.is_set():
        attempt(due_slot(datetime.now(ZONE)).isoformat(), publisher.HOME, publish)
        stop.wait(10)


if __name__ == "__main__":
    main()
