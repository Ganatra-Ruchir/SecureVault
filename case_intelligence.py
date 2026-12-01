"""Offline defensive case analysis of strictly structured, pseudonymous inputs."""
from collections import Counter, defaultdict
from datetime import timezone
import hashlib
import json
import math
import os
from pathlib import Path
import statistics
import tempfile

from forensic_engine import _id, _timestamp, _read_regular, _unique_object, normalize_events, correlate

MAX_ROWS = 2000
MAX_INPUT = 512 * 1024
PROTOCOLS = {"tcp", "udp", "icmp", "other"}


def read_json(path):
    try:
        return json.loads(_read_regular(path, MAX_INPUT).decode("utf8"),
                          object_pairs_hook=_unique_object)
    except (UnicodeError, RecursionError, OverflowError) as exc:
        raise ValueError("Invalid JSON input") from exc


def normalize_flows(rows):
    """Accept summary records only; no IP addresses, payloads or capture."""
    if not isinstance(rows, list) or len(rows) > MAX_ROWS:
        raise ValueError("Expected at most 2000 flow summaries")
    out = []
    ids = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"id","timestamp","device","protocol","bytes","source"}:
            raise ValueError("Unexpected flow summary fields")
        key = _id(row["id"])
        if key in ids:
            raise ValueError("Duplicate flow ID")
        ids.add(key)
        protocol = row["protocol"]
        count = row["bytes"]
        if not isinstance(protocol,str) or protocol not in PROTOCOLS or type(count) is not int or not 0 <= count <= 10**12:
            raise ValueError("Invalid protocol or byte count")
        out.append({"id":key,"timestamp":_timestamp(row["timestamp"]).isoformat(),
                    "device":_id(row["device"]),"protocol":protocol,"bytes":count,
                    "source":_id(row["source"])})
    return sorted(out,key=lambda x:(_timestamp(x["timestamp"]),x["id"]))


def analyze_flows(rows):
    """Robust within-device/protocol/source baseline; review hints, never a verdict."""
    rows = normalize_flows(rows)
    groups = defaultdict(list)
    protocol_bytes = Counter()
    findings = []
    insufficient = 0
    for row in rows:
        groups[(row["device"],row["protocol"],row["source"])].append(row)
        protocol_bytes[row["protocol"]] += row["bytes"]
    for key, group in sorted(groups.items()):
        # At least 10 strictly preceding samples; compare only with prior data.
        # Zero MAD is reported as insufficient rather than inventing a score.
        times=[_timestamp(r["timestamp"]) for r in group]
        for i,row in enumerate(group):
            history = [group[j]["bytes"] for j in range(max(0,i-50),i) if times[j] < times[i]]
            if len(history)<10:
                insufficient += 1
                continue
            median=statistics.median(history)
            mad=statistics.median(abs(x-median) for x in history)
            if mad==0:
                insufficient += 1
                continue
            score=0.67448975*(row["bytes"]-median)/mad
            if abs(score)>6:
                findings.append({"id":row["id"],"baseline_count":len(history),
                                 "median_bytes":median,"modified_z":round(score,3),
                                 "explanation":"Unusual volume relative to earlier imported summaries; check benign workload changes."})
    return {"rows":rows,"protocol_bytes":dict(sorted(protocol_bytes.items())),
            "review":findings,"insufficient_baseline":insufficient,
            "limitation":"Pseudonymous imported summaries only. No traffic inspection, detection guarantee or attribution."}


def normalize_recovery(model):
    """Each node has alternative recovery methods, each requiring all listed nodes."""
    if not isinstance(model, dict) or set(model)!={"roots","accounts"}:
        raise ValueError("Expected roots and accounts")
    roots, accounts=model["roots"],model["accounts"]
    if not isinstance(roots,list) or not isinstance(accounts,list) or len(roots)>50 or len(accounts)>100:
        raise ValueError("Recovery model too large")
    roots=[_id(r) for r in roots]
    if len(set(roots))!=len(roots):
        raise ValueError("Duplicate root")
    defined=set(roots)
    clean=[]
    for account in accounts:
        if not isinstance(account,dict) or set(account)!={"id","methods"}:
            raise ValueError("Invalid account model")
        name=_id(account["id"])
        if name in defined:
            raise ValueError("Duplicate recovery node")
        defined.add(name)
        methods=account["methods"]
        if not isinstance(methods,list) or len(methods)>10:
            raise ValueError("Invalid alternatives")
        result=[]
        for method in methods:
            if not isinstance(method,list) or not 1<=len(method)<=10:
                raise ValueError("A method needs one or more dependencies")
            refs=[_id(r) for r in method]
            if len(set(refs))!=len(refs):
                raise ValueError("Duplicate dependency")
            result.append(sorted(refs))
        clean.append({"id":name,"methods":result})
    if any(ref not in defined for a in clean for m in a["methods"] for ref in m):
        raise ValueError("Undefined recovery dependency")
    return {"roots":sorted(roots),"accounts":sorted(clean,key=lambda a:a["id"])}


def recovery_status(model, unavailable=()):
    """Least fixed point of available recovery methods (cycles do not bootstrap)."""
    model=normalize_recovery(model)
    if not isinstance(unavailable,(list,tuple,set)):
        raise ValueError("Expected unavailable root labels")
    lost=set(_id(x) for x in unavailable)
    if not lost.issubset(model["roots"]):
        raise ValueError("Only explicitly modeled roots may be unavailable")
    ready=set(model["roots"])-lost
    for _ in range(len(model["accounts"])):
        new={a["id"] for a in model["accounts"] if any(set(m)<=ready for m in a["methods"])}
        if new<=ready:
            break
        ready.update(new)
    recoverable=[a["id"] for a in model["accounts"] if a["id"] in ready]
    unresolved=[a["id"] for a in model["accounts"] if a["id"] not in ready]
    return {"recoverable":recoverable,"unresolved":unresolved,
            "limitation":"User-declared recovery model only; availability and provider policies are not verified."}


def synthetic_flows():
    return [{"id":f"flow-{i}","timestamp":f"2026-01-01T10:{i:02}:00Z",
             "device":"demo-device","protocol":"tcp" if i<12 else "udp",
             "bytes":(1000+(i%3)*100 if i!=11 else 9000),"source":"synthetic"}
            for i in range(14)]


def synthetic_recovery():
    return {"roots":["demo-device","offline-recovery"],
            "accounts":[{"id":"demo-mail","methods":[["demo-device"],["offline-recovery"]]},
                        {"id":"demo-notes","methods":[["demo-mail"]]},
                        {"id":"demo-calendar","methods":[["demo-device","demo-mail"]]}]}


def normalize_case(case):
    if not isinstance(case,dict) or set(case)!={"events","flows","recovery"}:
        raise ValueError("Invalid case schema")
    return {"events":normalize_events(case["events"]),"flows":normalize_flows(case["flows"]),
            "recovery":normalize_recovery(case["recovery"])}


def empty_case():
    return {"events":[],"flows":[],"recovery":{"roots":[],"accounts":[]}}


def canonical_bytes(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")


def report(case):
    """Deterministic aggregate-only report. No labels, identifiers or raw data."""
    case=normalize_case(case)
    events=correlate(case["events"])
    flows=analyze_flows(case["flows"])
    recovery=recovery_status(case["recovery"])
    result={"schema":"securevault-x-aggregate-v1",
            "event_count":len(events["timeline"]),"relationship_count":len(events["edges"]),
            "event_review_count":len(events["findings"]),
            "flow_count":len(flows["rows"]),"flow_review_count":len(flows["review"]),
            "insufficient_baseline_count":flows["insufficient_baseline"],
            "protocol_bytes":flows["protocol_bytes"],
            "modeled_account_count":len(case["recovery"]["accounts"]),
            "baseline_recoverable_count":len(recovery["recoverable"]),
            "limitations":[events["limitation"],flows["limitation"],recovery["limitation"],
                           "Aggregate report omits evidence identifiers and content. Not a security certification."]}
    result["report_sha256"]=hashlib.sha256(canonical_bytes(result)).hexdigest()
    return result


def write_new(path, data):
    """Private temporary file + atomic no-clobber publish, never overwrite."""
    dest=Path(path)
    fd,name=tempfile.mkstemp(prefix=".svx-",dir=dest.parent)
    try:
        with os.fdopen(fd,"wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(name,dest)
    finally:
        try:
            os.unlink(name)
        except FileNotFoundError:
            pass


def export_report(path,case):
    write_new(path,canonical_bytes(report(case))+b"\n")
