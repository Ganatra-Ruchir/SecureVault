"""Offline document integrity review. Explicitly selected files only.

No discovery, raw contents, path retention, credential-store access or network.
A trusted baseline must be created before the changes under review.
"""
import hashlib
from token_format import decrypt_canonical
import json
import os
import stat
from pathlib import Path
from datetime import datetime, timezone
from cryptography.fernet import InvalidToken
from case_archive import _key
from case_intelligence import canonical_bytes, write_new
from forensic_engine import _id, _timestamp, _unique_object, _read_regular

MAX_FILE=64*1024*1024
MAX_RECORDS=100
MAX_ARCHIVE=256*1024
MAGIC=b"SVXINT1\x00"


def fingerprint(path):
    """Hash one chosen regular file, streaming with a strict byte limit."""
    path=Path(path)
    if path.is_symlink():
        raise ValueError("Symbolic links are unsupported")
    flags=os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)
    fd=os.open(path,flags)
    with os.fdopen(fd,"rb") as stream:
        before=os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size>MAX_FILE:
            raise ValueError("Select a regular file up to 64 MiB")
        digest=hashlib.sha256()
        total=0
        while True:
            block=stream.read(min(256*1024,MAX_FILE+1-total))
            if not block:
                break
            total+=len(block)
            if total>MAX_FILE:
                raise ValueError("File exceeds limit")
            digest.update(block)
        after=os.fstat(stream.fileno())
        if total!=before.st_size or (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise ValueError("File changed while reading")
    return {"sha256":digest.hexdigest(),"size":total}


def normalize_records(records):
    if not isinstance(records,dict) or len(records)>MAX_RECORDS:
        raise ValueError("Expected at most 100 explicitly labeled items")
    out={}
    for label,item in records.items():
        label=_id(label)
        if not isinstance(item,dict) or set(item)!={"sha256","size"}:
            raise ValueError("Invalid fingerprint")
        digest=item["sha256"]
        size=item["size"]
        if not isinstance(digest,str) or len(digest)!=64 or any(c not in "0123456789abcdef" for c in digest) or type(size) is not int or not 0<=size<=MAX_FILE:
            raise ValueError("Invalid fingerprint values")
        out[label]={"sha256":digest,"size":size}
    return dict(sorted(out.items()))


def baseline(records, created=None):
    clean=normalize_records(records)
    if not clean:
        raise ValueError("At least one approved item required")
    body={"schema":"svx-integrity-v1","created":_timestamp(created or datetime.now(timezone.utc).isoformat()).isoformat(),"records":clean}
    return {**body,"sha256":hashlib.sha256(canonical_bytes(body)).hexdigest()}


def validate_baseline(value):
    if not isinstance(value,dict) or set(value)!={"schema","created","records","sha256"}:
        raise ValueError("Invalid baseline")
    clean=baseline(value["records"],value["created"])
    if clean!=value:
        raise ValueError("Baseline validation failed")
    return clean


def review(approved,observed):
    approved=validate_baseline(approved)
    observed=normalize_records(observed)
    expected=approved["records"]
    rows=[]
    for label in sorted(expected.keys()|observed.keys()):
        if label not in expected:
            status="unlisted"
        elif label not in observed:
            status="not_checked"
        else:
            status="match" if expected[label]==observed[label] else "changed"
        rows.append({"id":label,"status":status})
    counts={key:sum(r["status"]==key for r in rows) for key in ("match","changed","not_checked","unlisted")}
    return {"schema":"svx-integrity-review-v1","baseline_sha256":approved["sha256"],"counts":counts,"rows":rows,
            "complete_match":counts["match"]==len(expected) and not counts["unlisted"],
            "limitation":"Only supplied items checked. Matching bytes do not prove safety, authorization or baseline freshness."}


def save_baseline(path,value,password):
    value=validate_baseline(value)
    salt=os.urandom(16)
    raw=MAGIC+salt+_key(password,salt).encrypt(canonical_bytes(value))
    if len(raw)>MAX_ARCHIVE:
        raise ValueError("Baseline too large")
    write_new(path,raw)


def open_baseline(path,password):
    raw=_read_regular(path,MAX_ARCHIVE)
    n=len(MAGIC)
    if not raw.startswith(MAGIC) or len(raw)<=n+16:
        raise ValueError("Unsupported integrity baseline")
    try:
        return validate_baseline(json.loads(decrypt_canonical(_key(password,raw[n:n+16]),raw[n+16:]).decode("ascii"),object_pairs_hook=_unique_object))
    except (InvalidToken,UnicodeError,RecursionError,OverflowError) as exc:
        raise ValueError("Baseline authentication failed") from exc


def export_review(path,approved,observed):
    result=review(approved,observed)
    # No per-file digests, names, labels, file paths or contents in shareable report.
    result.pop("rows")
    result["report_sha256"]=hashlib.sha256(canonical_bytes(result)).hexdigest()
    write_new(path,canonical_bytes(result)+b"\n")
