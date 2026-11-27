"""Private file exchange with the fixed, network-disabled Mihomo worker."""

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from time import monotonic, sleep
from uuid import uuid4

GEO = {"geosite": "GeoSite.dat", "geoip": "GeoIP.dat", "mmdb": "Country.mmdb", "asn": "ASN.mmdb"}
WORKER = ".worker"
CORE = "/usr/local/bin/mihomo"
WAIT = 65


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def emit(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value))
    temporary.replace(path)


def inputs(directory, profile):
    files = [profile, *GEO.values()]
    if any((directory / name).is_symlink() for name in files):
        raise RuntimeError("Validation inputs cannot be symbolic links")
    return {name: digest(directory / name) for name in files}


def live_worker(spool):
    try:
        worker = json.loads((spool / WORKER).read_bytes())
        if 0 <= monotonic() - worker["seen"] < 4:
            return worker["id"]
    except (FileNotFoundError, KeyError, TypeError, ValueError):
        pass
    return None


def check_core(directory, target, phase, raw):
    spool = directory.parent
    deadline = monotonic() + WAIT
    while (worker := live_worker(spool)) is None:
        if monotonic() >= deadline:
            raise RuntimeError("Offline validator is not ready")
        sleep(0.2)
    name = f"check-{uuid4().hex}"
    profile = f"{name}.yaml"
    (directory / profile).write_bytes(raw)
    job = {"target": target, "phase": phase, "worker": worker, "run": directory.name,
           "profile": profile, "inputs": inputs(directory, profile)}
    emit(directory / f"{name}.request", job)
    result = directory / f"{name}.result"
    while monotonic() < deadline:
        if live_worker(spool) != worker:
            raise RuntimeError("Offline validator stopped or restarted")
        if result.is_file():
            record = json.loads(result.read_bytes())
            if record != {"job": job, "passed": True} or inputs(directory, profile) != job["inputs"]:
                raise RuntimeError("Offline Mihomo validation failed or result did not match inputs")
            return
        sleep(0.2)
    raise RuntimeError("Offline validator did not finish before deadline")


def process(path, worker, beat):
    result = path.with_suffix(".result")
    if result.is_file() or path.is_symlink() or path.parent.is_symlink():
        return
    job = json.loads(path.read_bytes())
    profile = path.with_suffix(".yaml").name
    if (job["worker"] != worker or job["run"] != path.parent.name or job["profile"] != profile
            or not re.fullmatch(r"check-[0-9a-f]{32}", path.stem)):
        return
    passed = False
    if job["inputs"] == inputs(path.parent, profile):
        deadline = monotonic() + WAIT - 5
        with subprocess.Popen([CORE, "-t", "-d", str(path.parent), "-f", str(path.parent / profile)],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
            while True:
                beat()
                try:
                    output = proc.communicate(timeout=0.5)[0]
                    passed = proc.returncode == 0 and b"invalid configuration" not in output.lower()
                    break
                except subprocess.TimeoutExpired:
                    if monotonic() >= deadline:
                        proc.kill()
                        proc.communicate()
                        break
        passed = passed and job["inputs"] == inputs(path.parent, profile)
    emit(result, {"job": job, "passed": passed})


def main():
    os.umask(0o077)
    spool = Path("/validation")
    worker = uuid4().hex

    def beat():
        emit(spool / WORKER, {"id": worker, "seen": monotonic()})

    while True:
        beat()
        for path in sorted(spool.glob("run-*/check-*.request")):
            try:
                process(path, worker, beat)
            except (FileNotFoundError, KeyError, TypeError, ValueError, RuntimeError):
                # The publisher can abandon and remove a private job at any time.
                continue
        sleep(0.2)


if __name__ == "__main__":
    main()
