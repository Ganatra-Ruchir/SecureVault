"""Explicitly saved, encrypted review history. No identity or raw inputs."""
import json
import os
from datetime import datetime, timezone
from cryptography.fernet import InvalidToken
from case_archive import _key
from case_intelligence import canonical_bytes,write_new
from forensic_engine import _timestamp,_read_regular,_unique_object
from token_format import decrypt_canonical
from integrity import fingerprint

MAGIC=b"SVXNEXUS1\x00"
LIMIT=128*1024
MAX_REVIEWS=52
STATES=("not_checked","unknown","attention","observed")
LINKS=("not_checked","invalid","review","inconclusive")
COMPARE=("not_checked","match","different","unavailable")


def snapshot(device,link,signs,privacy,comparison="not_checked",created=None):
    fw=device["firewall"] if device else None
    lock=device["lock"]["status"] if device else None
    state="not_checked" if device is None else (
        "attention" if (fw and any(v is False for v in fw.values())) or lock=="not_enabled_by_policy"
        else "unknown" if fw is None or any(v is None for v in fw.values()) or lock!="configured"
        else "observed")
    row={"created":created or datetime.now(timezone.utc).isoformat(),"device":state,
         "link":link or "not_checked","signs":signs,"privacy":privacy,"comparison":comparison}
    return validate_row(row)


def validate_row(row):
    if not isinstance(row,dict) or set(row)!={"created","device","link","signs","privacy","comparison"}:
        raise ValueError("Invalid review record")
    if row["device"] not in STATES or row["link"] not in LINKS or row["comparison"] not in COMPARE:
        raise ValueError("Invalid observation status")
    if type(row["signs"]) is not int or not 0<=row["signs"]<=5 or type(row["privacy"]) is not int or not 0<=row["privacy"]<=6:
        raise ValueError("Invalid review counts")
    return {**row,"created":_timestamp(row["created"]).isoformat()}


def validate_history(rows):
    if not isinstance(rows,list) or len(rows)>MAX_REVIEWS:
        raise ValueError("Review history limit exceeded")
    return [validate_row(r) for r in rows]


def append_review(rows,row):
    rows=validate_history(rows)
    if len(rows)>=MAX_REVIEWS:
        raise ValueError("History full. Save separately and start a new history.")
    return rows+[validate_row(row)]


def save_history(path,rows,password):
    rows=validate_history(rows)
    if not rows:
        raise ValueError("No captured reviews")
    salt=os.urandom(16)
    raw=MAGIC+salt+_key(password,salt).encrypt(canonical_bytes({"schema":"nexus-history-v1","reviews":rows}))
    if len(raw)>LIMIT:
        raise ValueError("History too large")
    write_new(path,raw)


def open_history(path,password):
    raw=_read_regular(path,LIMIT)
    n=len(MAGIC)
    if not raw.startswith(MAGIC) or len(raw)<=n+16:
        raise ValueError("Unsupported review history")
    try:
        value=json.loads(decrypt_canonical(_key(password,raw[n:n+16]),raw[n+16:]).decode("ascii"),object_pairs_hook=_unique_object)
        if not isinstance(value,dict) or set(value)!={"schema","reviews"} or value["schema"]!="nexus-history-v1":
            raise ValueError("Invalid review history")
        return validate_history(value["reviews"])
    except (InvalidToken,UnicodeError,RecursionError,OverflowError) as exc:
        raise ValueError("History authentication failed") from exc


def compare_pair(first,second):
    """Compare explicit copies only. Never return a filename or fingerprint."""
    try:
        if os.path.samefile(first,second):
            return "unavailable"
        a,b=fingerprint(first),fingerprint(second)
        return "match" if a==b else "different"
    except (OSError,ValueError,TypeError):
        return "unavailable"
