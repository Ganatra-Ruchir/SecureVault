"""Bounded, offline, read-only analysis of explicitly selected evidence.

No discovery, network access, credential extraction, execution or raw memory
dump parsing. The engine returns derived metadata rather than file contents.
"""
import hashlib
from format_analysis import inspect_structure
import json
import math
import os
import re
import stat
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

MAX_FILE = 8 * 1024 * 1024
MAX_EVENTS = 2000
MAX_EVENT_BYTES = 512 * 1024
BLOCK = 64 * 1024
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
KINDS = frozenset({"login_success","login_failure","file_changed","permission_changed",
                   "device_registered","alert","observation"})
SIGNATURES = ((b"%PDF-", "PDF", {".pdf"}),
              (b"\x89PNG\r\n\x1a\n", "PNG", {".png"}),
              (b"\xff\xd8\xff", "JPEG", {".jpg",".jpeg"}),
              (b"PK\x03\x04", "ZIP container", {".zip",".docx",".xlsx",".pptx",".jar"}),
              (b"\x7fELF", "ELF", {".elf",".so",""}),
              (b"MZ", "DOS/PE candidate", {".exe",".dll",".sys"}),
              (b"GIF87a", "GIF", {".gif"}), (b"GIF89a", "GIF", {".gif"}),
              (b"SQLite format 3\x00", "SQLite", {".db",".sqlite",".sqlite3"}),
              (b"RIFF", "RIFF candidate", {".wav",".avi",".webp"}),
              (b"\x1f\x8b", "GZIP", {".gz",".tgz"}),
              (b"BM", "BMP candidate", {".bmp",".dib"}),
              (b"II*\x00", "TIFF", {".tif",".tiff"}), (b"MM\x00*", "TIFF", {".tif",".tiff"}))


def _read_regular(path, limit):
    path = Path(path)
    if path.is_symlink():
        raise ValueError("Symbolic links are unsupported")
    # Nonblocking flag prevents waiting indefinitely on special files on POSIX.
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd,"rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            raise ValueError("Select a regular file within the size limit")
        data = stream.read(limit+1)
        after = os.fstat(stream.fileno())
        if len(data)>limit or len(data)!=before.st_size or (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise ValueError("File changed during analysis or exceeds size limit")
    return data


def _entropy_counts(counts, size):
    if not size:
        return 0.0
    return -sum((n/size)*math.log2(n/size) for n in counts.values() if n)


def entropy(data):
    return _entropy_counts(Counter(data),len(data))


def analyze_file(path):
    """Hash selected bytes and produce structural indicators, not malware verdicts."""
    data = _read_regular(path,MAX_FILE)
    suffix = Path(path).suffix.casefold()
    detected, allowed = next(((label,exts) for prefix,label,exts in SIGNATURES if data.startswith(prefix)),("Unknown",set()))
    # Derive both global and block entropy in one histogram pass.
    blocks=[]
    global_counts=Counter()
    for offset in range(0,len(data),BLOCK):
        block=data[offset:offset+BLOCK]
        counts=Counter(block)
        global_counts.update(counts)
        blocks.append({"offset":offset,"length":len(block),
                       "entropy":round(_entropy_counts(counts,len(block)),4)})
    global_entropy=_entropy_counts(global_counts,len(data))
    flags=[]
    if allowed and suffix not in allowed:
        flags.append("Extension differs from recognized signature")
    if len(data)>=1024 and global_entropy>=7.7:
        flags.append("High byte diversity; compression or encryption may explain it")
    return {"sha256":hashlib.sha256(data).hexdigest(),"size":len(data),
            "signature":detected,"entropy":round(global_entropy,4),
            "blocks":blocks,"indicators":flags,"structure":inspect_structure(data),
            "limitation":"Signature and entropy are structural observations, not proof of malware."}


def _id(value):
    if not isinstance(value,str) or not IDENTIFIER.fullmatch(value):
        raise ValueError("Identifiers must be pseudonymous ASCII labels of 1–64 characters")
    return value


def _timestamp(value):
    if not isinstance(value,str) or len(value)>40:
        raise ValueError("Invalid timestamp")
    parsed=datetime.fromisoformat(value.replace("Z","+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Timestamp requires explicit UTC offset")
    return parsed.astimezone(timezone.utc)


def _unique_object(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key]=value
    return result


def normalize_events(events):
    if not isinstance(events,list) or len(events)>MAX_EVENTS:
        raise ValueError("Expected an event list with at most 2000 rows")
    seen=set()
    output=[]
    for row in events:
        if not isinstance(row,dict) or set(row)!={"id","timestamp","kind","actor","asset","source"}:
            raise ValueError("Event rows must contain only the documented six fields")
        event_id=_id(row["id"])
        if event_id in seen:
            raise ValueError("Duplicate event identifier")
        seen.add(event_id)
        kind=row["kind"]
        if not isinstance(kind,str) or kind not in KINDS:
            raise ValueError("Unsupported event kind")
        output.append({"id":event_id,"timestamp":_timestamp(row["timestamp"]).isoformat(),
                       "kind":kind,"actor":_id(row["actor"]),"asset":_id(row["asset"]),
                       "source":_id(row["source"])})
    return sorted(output,key=lambda event:(_timestamp(event["timestamp"]),event["id"]))


def import_events(path):
    raw=_read_regular(path,MAX_EVENT_BYTES)
    try:
        return normalize_events(json.loads(raw.decode("utf-8"),object_pairs_hook=_unique_object))
    except (UnicodeError,RecursionError,OverflowError) as exc:
        raise ValueError("Invalid event document") from exc


def correlate(events):
    """Construct observed relationships and deterministic review hypotheses.

    IDs are scoped to this imported case. Same labels do not establish a real
    identity; actor and asset namespaces remain separate. No exploitability
    prediction or inferred attribution.
    """
    timeline=normalize_events(events)
    edges=defaultdict(list)
    failures=defaultdict(list)
    findings=[]
    for event in timeline:
        key=(event["actor"],event["asset"])
        edges[key].append(event["id"])
        timestamp=_timestamp(event["timestamp"])
        # Never combine authentication counts across unverified source labels.
        history=failures[(*key,event["source"])]
        history[:]=[(t,i) for t,i in history if (timestamp-t).total_seconds()<=300]
        if event["kind"]=="login_failure":
            history.append((timestamp,event["id"]))
        elif event["kind"]=="login_success":
            earlier=[(t,i) for t,i in history if t<timestamp]
            if len(earlier)>=3:
                findings.append({"rule":"Repeated failures followed by success",
                                 "level":"review","event_ids":[i for _,i in earlier]+[event["id"]],
                                 "explanation":"At least three reported failures in five minutes before a reported success for the same actor, asset and source labels. Could be ordinary retries; verify source logs."})
            history.clear()
    return {"timeline":timeline,
            "nodes":sorted([{"id":"actor:"+a,"label":a,"type":"actor"} for a in {k[0] for k in edges}]+
                           [{"id":"asset:"+a,"label":a,"type":"asset"} for a in {k[1] for k in edges}],key=lambda n:n["id"]),
            "edges":[{"from":"actor:"+a,"to":"asset:"+b,"event_ids":ids} for (a,b),ids in sorted(edges.items())],
            "findings":findings,
            "limitation":"Imported observations are unverified claims. Temporal proximity is not causation."}


def synthetic_events():
    return [
      {"id":f"event-{i}","timestamp":f"2026-01-01T09:0{i}:00Z","kind":kind,
       "actor":"demo-actor","asset":"demo-asset","source":"synthetic"}
      for i,kind in enumerate(("login_failure","login_failure","login_failure","login_success","observation"))
    ]+[{"id":"event-5","timestamp":"2026-01-01T09:05:00Z","kind":"file_changed",
         "actor":"demo-reviewer","asset":"demo-document","source":"synthetic"}]
