"""Versioned encrypted defensive casebooks with reproducible provenance.

Only normalized pseudonymous observations, aggregate flows and declared
recovery models. No credential-store access, background acquisition or
raw evidence retention. A chain proves internal consistency, not authenticity
of source claims or resistance to rollback of the whole archive.
"""
import hashlib
from token_format import decrypt_canonical
import json
import os
from datetime import datetime, timezone

from case_archive import _key
from case_intelligence import normalize_case, canonical_bytes, write_new, report
from forensic_engine import _read_regular, _unique_object, _timestamp
from cryptography.fernet import InvalidToken

MAGIC=b"SVXBOOK1\x00"
LIMIT=24*1024*1024
MAX_REVISIONS=8
ZERO="0"*64


def digest(value):
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _revision(case,number,previous,created):
    model=normalize_case(case)
    body={"number":number,"previous":previous,"created":_timestamp(created).isoformat(),
          "components":{key:digest(value) for key,value in model.items()},
          "model":model}
    return {**body,"sha256":digest(body)}


def validate_book(book):
    if not isinstance(book,dict) or set(book)!={"schema","revisions"} or book["schema"]!="svx-casebook-v1":
        raise ValueError("Unsupported casebook")
    rows=book["revisions"]
    if not isinstance(rows,list) or len(rows)>MAX_REVISIONS:
        raise ValueError("Invalid revision count")
    checked=[]
    prior=ZERO
    for i,row in enumerate(rows,1):
        if not isinstance(row,dict) or set(row)!={"number","previous","created","components","model","sha256"}:
            raise ValueError("Invalid revision structure")
        if type(row["number"]) is not int or row["number"]!=i:
            raise ValueError("Invalid revision number")
        expected=_revision(row["model"],i,prior,row["created"])
        if expected!=row:
            raise ValueError("Revision integrity check failed")
        checked.append(expected)
        prior=expected["sha256"]
    return {"schema":"svx-casebook-v1","revisions":checked}


def empty_book():
    return {"schema":"svx-casebook-v1","revisions":[]}


def checkpoint(book,case,created=None):
    clean=validate_book(book)
    rows=clean["revisions"]
    if len(rows)>=MAX_REVISIONS:
        raise ValueError("Casebook revision limit reached")
    model=normalize_case(case)
    if rows and model==rows[-1]["model"]:
        raise ValueError("No changes since latest checkpoint")
    stamp=created if created is not None else datetime.now(timezone.utc).isoformat()
    rows.append(_revision(model,len(rows)+1,rows[-1]["sha256"] if rows else ZERO,stamp))
    return clean


def _changes(before,after):
    a={r["id"]:r for r in before}
    b={r["id"]:r for r in after}
    return {"added":len(b.keys()-a.keys()),"removed":len(a.keys()-b.keys()),
            "changed":sum(a[k]!=b[k] for k in a.keys()&b.keys()),
            "unchanged":sum(a[k]==b[k] for k in a.keys()&b.keys())}


def compare_cases(before,after):
    """Aggregate comparison only; no target ranking, labels or raw content."""
    a,b=normalize_case(before),normalize_case(after)
    left,right=report(a),report(b)
    return {"events":_changes(a["events"],b["events"]),
            "flows":_changes(a["flows"],b["flows"]),
            "recovery_model_changed":a["recovery"]!=b["recovery"],
            "event_review_delta":right["event_review_count"]-left["event_review_count"],
            "flow_review_delta":right["flow_review_count"]-left["flow_review_count"],
            "limitation":"Compare same-scope pseudonymous snapshots. Differences are not proof of an incident or attribution."}


def save_book(path,book,password):
    clean=validate_book(book)
    if not clean["revisions"]:
        raise ValueError("Create a checkpoint first")
    payload=canonical_bytes(clean)
    if len(payload)>LIMIT*3//4-256:
        raise ValueError("Casebook exceeds archive capacity")
    salt=os.urandom(16)
    blob=MAGIC+salt+_key(password,salt).encrypt(payload)
    if len(blob)>LIMIT:
        raise ValueError("Casebook exceeds archive capacity")
    write_new(path,blob)


def open_book(path,password):
    blob=_read_regular(path,LIMIT)
    start=len(MAGIC)
    if not blob.startswith(MAGIC) or len(blob)<=start+16:
        raise ValueError("Unsupported casebook archive")
    try:
        raw=decrypt_canonical(_key(password,blob[start:start+16]),blob[start+16:])
        return validate_book(json.loads(raw.decode("ascii"),object_pairs_hook=_unique_object))
    except (InvalidToken,UnicodeError,OverflowError,RecursionError) as exc:
        raise ValueError("Casebook authentication or validation failed") from exc
