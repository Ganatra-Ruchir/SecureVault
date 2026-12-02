"""User-selected local evidence manifest. No collection, upload or legal claims."""
import hashlib
import json
import os
from pathlib import Path
import stat

MAX_FILES = 64
CHUNK = 1024*1024


def evidence_manifest(paths):
    if not isinstance(paths, (list, tuple)) or not 1 <= len(paths) <= MAX_FILES:
        raise ValueError("Select 1 to 64 regular files")
    rows = []
    for i, value in enumerate(paths, 1):
        p = Path(value)
        flags = os.O_RDONLY | getattr(os,"O_BINARY",0) | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_NONBLOCK",0)
        with os.fdopen(os.open(p,flags),"rb") as f:
            before = os.fstat(f.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("Only regular evidence files are supported")
            h = hashlib.sha256()
            size = 0
            while block := f.read(CHUNK):
                h.update(block)
                size += len(block)
            after = os.fstat(f.fileno())
            if size != before.st_size or before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns:
                raise ValueError("File changed while being read")
        # Use neutral IDs, not file names, absolute paths or content.
        rows.append({"id": i, "bytes": size, "sha256": h.hexdigest()})
    encoded = json.dumps(rows, sort_keys=True, separators=(",",":")).encode("utf8")
    return {"schema": 1, "files": rows, "manifest_sha256": hashlib.sha256(encoded).hexdigest(),
            "limitation": "Hashes support later comparison; they do not establish provenance, legal admissibility, or a trusted timestamp."}


def verify_manifest(paths, expected):
    actual = evidence_manifest(paths)
    return (actual["files"] == expected.get("files")
            and actual["manifest_sha256"] == expected.get("manifest_sha256"))
