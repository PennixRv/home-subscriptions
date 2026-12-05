"""Run the configured Shanghai-time schedule without replaying old slots."""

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


def due_slot(now, guarded=False):
    local = now.astimezone(ZONE).replace(second=0, microsecond=0)
    if guarded:
        slot = local.replace(hour=local.hour // 6 * 6, minute=5)
        return slot if slot <= local else slot - timedelta(hours=6)
    if local.minute >= 35:
        return local.replace(minute=35)
    if local.minute >= 5:
        return local.replace(minute=5)
    return (local - timedelta(hours=1)).replace(minute=35)


def publish_cycle(args, key, guarded, *, slot=None):
    released = (publisher.HOME / "guarded-release.json").is_file()
    if guarded != released:
        raise RuntimeError("Schedule mode does not match the verified native publication mode")
    if guarded:
        candidate = publisher.preview(args, native_after=slot.replace(minute=0)) if slot else publisher.preview(args)
        publisher.run_guarded(args, key)
        return not (candidate["outage"] or candidate.get("degraded_sources"))
    else:
        publisher.run(args, key)
        return True


def attempt(slot, home, publish, *, guarded=False, now=None):
    marker = home / (".guarded-scheduled-slot.json" if guarded else ".scheduled-slot.json")
    with (home / ".publish.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        if marker.exists():
            prior = json.loads(marker.read_bytes())
            if (prior["slot"] > slot or (prior["slot"] == slot and
                    (not guarded or prior["status"] == "verified" or now.isoformat() < prior["retry_after"]))):
                return
        if (home / "pending-release.json").exists():
            # A manual recovery decides completion; do not consume another slot meanwhile.
            return
        record = {"slot": slot, "status": "started"}
        if guarded:
            record["retry_after"] = (now + timedelta(minutes=30)).isoformat()
        write_state(marker, record)
        try:
            result = publish()
        except publisher.StabilityPending as error:
            retry = datetime.fromtimestamp(error.retry_after / 1000, ZONE).isoformat()
            write_state(marker, {**record, "status": "waiting_stability", "retry_after": retry})
            print(f"Scheduled publication waiting for stability until {retry}", flush=True)
        except publisher.NativeUnlockPending as error:
            write_state(marker, {**record, "status": "waiting_native",
                                 "retry_after": (now + timedelta(minutes=5)).isoformat()})
            print(f"Scheduled publication waiting: {error}", flush=True)
        except Exception as error:  # noqa: BLE001 - record failed slot and redact external errors
            write_state(marker, {**record, "status": "failed"})
            message = str(error) if type(error) is RuntimeError else type(error).__name__
            print(f"Scheduled publication stopped: {message}", flush=True)
        else:
            write_state(marker, {**record, "status": "degraded" if result is False else "verified"})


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
    mode = os.environ.get("PUBLISH_SCHEDULE_MODE", "legacy")
    if mode not in {"legacy", "guarded"}:
        raise SystemExit("Invalid PUBLISH_SCHEDULE_MODE")
    guarded = mode == "guarded"
    args = publisher.load_configuration(Path("/run/publisher/config.json"))

    def publish(slot):
        key = Path("/run/publisher/maintenance.key").read_text().strip()
        if not key:
            raise RuntimeError("Maintenance key is empty")
        return publish_cycle(args, key, guarded, slot=slot)

    while not stop.is_set():
        now = datetime.now(ZONE)
        slot = due_slot(now, guarded=guarded)
        attempt(slot.isoformat(), publisher.HOME, lambda slot=slot: publish(slot), guarded=guarded, now=now)
        stop.wait(10)


if __name__ == "__main__":
    main()
