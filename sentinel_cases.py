"""Explicit encrypted case checkpoints, with historical evidence only.

No raw content, personal identifiers, secrets, URLs or file paths in the
archive. Completion is user-reported, not remediation verification.
"""
from dataclasses import asdict
from datetime import datetime, timezone
import json
import os
from cryptography.fernet import InvalidToken
from case_archive import _key
from case_intelligence import canonical_bytes, write_new
from forensic_engine import _read_regular, _unique_object
from token_format import decrypt_canonical
from sentinel_evidence import Evidence, EvidenceSession, VOCAB

MAGIC=b"SVXSENTCASE1\x00"
SCHEMA="sentinel-case-v1"
LIMIT=256*1024
MAX_CHECKPOINTS=40
KINDS=("suspicious_message","device_review","recovery_practice","general_review")


def _time(value):
    if not isinstance(value,str) or len(value)>40:
        raise ValueError("Invalid checkpoint time")
    stamp=datetime.fromisoformat(value)
    if stamp.utcoffset() is None:
        raise ValueError("Time requires timezone")
    return stamp.astimezone(timezone.utc).isoformat()


def _projection(records):
    if not isinstance(records,list) or len(records)>len(VOCAB):
        raise ValueError("Invalid evidence collection")
    session=EvidenceSession()
    seen=set()
    clean=[]
    for row in records:
        if not isinstance(row,dict) or set(row)!={"source","value","state","collected_at"}:
            raise ValueError("Invalid evidence fields")
        evidence=Evidence(**row)
        if evidence.source in seen:
            raise ValueError("Duplicate evidence source")
        seen.add(evidence.source)
        session.put(evidence.source,evidence.value)
        clean.append(asdict(evidence))
    return clean,session.actions()


def checkpoint(session,reported_done=()):
    return _validate_checkpoint({
        "captured_at":datetime.now(timezone.utc).isoformat(),
        "evidence":[asdict(r) for r in session.records()],
        "reported_done":list(reported_done),
    })


def _validate_checkpoint(row):
    if not isinstance(row,dict) or set(row)!={"captured_at","evidence","reported_done"}:
        raise ValueError("Invalid checkpoint")
    captured=_time(row["captured_at"])
    evidence,actions=_projection(row["evidence"])
    allowed={a.id for a in actions}
    done=row["reported_done"]
    if not isinstance(done,list) or len(done)>len(allowed) or any(not isinstance(x,str) or x not in allowed for x in done) or len(set(done))!=len(done):
        raise ValueError("Invalid self-reported action IDs")
    return {"captured_at":captured,"evidence":evidence,"reported_done":sorted(done)}


def validate(case):
    if not isinstance(case,dict) or set(case)!={"schema","kind","checkpoints"} or case["schema"]!=SCHEMA or not isinstance(case["kind"],str) or case["kind"] not in KINDS:
        raise ValueError("Invalid case schema")
    rows=case["checkpoints"]
    if not isinstance(rows,list) or not 1<=len(rows)<=MAX_CHECKPOINTS:
        raise ValueError("Case checkpoint limit")
    return {"schema":SCHEMA,"kind":case["kind"],"checkpoints":[_validate_checkpoint(r) for r in rows]}


def new_case(kind,session):
    return validate({"schema":SCHEMA,"kind":kind,"checkpoints":[checkpoint(session)]})


def append_checkpoint(case,session,reported_done=()):
    clean=validate(case)
    return validate({**clean,"checkpoints":clean["checkpoints"]+[checkpoint(session,reported_done)]})


def report_actions(row):
    clean=_validate_checkpoint(row)
    _,actions=_projection(clean["evidence"])
    return [(a.id,a.title,a.instruction,"reported_done" if a.id in clean["reported_done"] else "open") for a in actions]


def save_case(path,case,password):
    clean=validate(case)
    salt=os.urandom(16)
    blob=MAGIC+salt+_key(password,salt).encrypt(canonical_bytes(clean))
    if len(blob)>LIMIT:
        raise ValueError("Case exceeds limit")
    write_new(path,blob)
    if _read_regular(path,LIMIT)!=blob:
        raise OSError("Archive published but readback not verified")


def open_case(path,password):
    blob=_read_regular(path,LIMIT)
    n=len(MAGIC)
    if not blob.startswith(MAGIC) or len(blob)<=n+16:
        raise ValueError("Unsupported case format")
    try:
        return validate(json.loads(decrypt_canonical(_key(password,blob[n:n+16]),blob[n+16:]).decode("ascii"),object_pairs_hook=_unique_object))
    except (InvalidToken,UnicodeError,RecursionError,OverflowError,TypeError) as exc:
        raise ValueError("Case authentication or validation failed") from exc
