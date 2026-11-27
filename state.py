import json
import os
from tempfile import NamedTemporaryFile


def sync_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_state(path, data):
    pending = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as output:
            pending = output.name
            output.write(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode() + b"\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(pending, path)
        sync_directory(path.parent)
    finally:
        if pending is not None and os.path.exists(pending):
            os.unlink(pending)
