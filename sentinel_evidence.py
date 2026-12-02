"""Typed, bounded, session-only evidence and deterministic action projection.

The contract is deliberately closed: no arbitrary text, identifiers, paths,
credentials, raw artifacts or executable instructions can enter a record.
Evidence of a warning indicator is not evidence of fraud. A reported action
is not a verified remediation. No network, persistence or automatic actions.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
from case_intelligence import write_new

SCHEMA="sentinel-evidence-v1"
# Fixed vocabulary: source -> accepted (value, verification state) pairs.
VOCAB={
    "message":{"review":"inferred","inconclusive":"unknown","invalid":"unknown"},
    "link":{"review":"inferred","inconclusive":"unknown","invalid":"unknown"},
    "firewall":{"attention":"observed","configured":"observed","unknown":"unknown"},
    "lock":{"configured":"observed","attention":"observed","unknown":"unknown"},
    "warning_signs":{"reported":"reported","none_reported":"reported"},
    "privacy":{"incomplete":"reported","reviewed":"reported"},
}
LABELS={"message":"Message review","link":"Link review","firewall":"Firewall configuration",
        "lock":"Inactivity-lock policy","warning_signs":"Selected warning signs","privacy":"Privacy review"}


@dataclass(frozen=True,slots=True)
class Evidence:
    source: str
    value: str
    state: str
    collected_at: str

    def __post_init__(self):
        if not isinstance(self.source,str) or self.source not in VOCAB:
            raise ValueError("Unsupported evidence source")
        if not isinstance(self.value,str) or VOCAB[self.source].get(self.value)!=self.state:
            raise ValueError("Unsupported evidence value or verification state")
        if not isinstance(self.collected_at,str) or len(self.collected_at)>40:
            raise ValueError("Invalid collection time")
        date=datetime.fromisoformat(self.collected_at)
        if date.utcoffset() is None:
            raise ValueError("Collection time must include timezone")


@dataclass(frozen=True,slots=True)
class Action:
    id: str
    title: str
    instruction: str
    target: str
    priority: str
    evidence: tuple[str,...]


class EvidenceSession:
    """At most one current record per fixed source; no history or personal IDs."""
    def __init__(self):
        self._records={}

    def put(self,source,value):
        if not isinstance(source,str) or source not in VOCAB or not isinstance(value,str) or value not in VOCAB[source]:
            raise ValueError("Unknown evidence")
        record=Evidence(source,value,VOCAB[source][value],datetime.now(timezone.utc).isoformat())
        self._records[source]=record
        return record

    def clear(self,source):
        if not isinstance(source,str) or source not in VOCAB:
            raise ValueError("Unknown evidence source")
        self._records.pop(source,None)

    def records(self):
        return tuple(self._records[key] for key in VOCAB if key in self._records)

    def ingest_device(self,result):
        fw=result["firewall"]
        lock=result["lock"]["status"]
        if fw is not None and (not isinstance(fw,dict) or set(fw)!={"Domain","Private","Public"} or any(v is not None and type(v) is not bool for v in fw.values())):
            raise ValueError("Invalid firewall observation")
        if lock not in ("configured","not_enabled_by_policy","unknown","unsupported"):
            raise ValueError("Invalid lock observation")
        self.put("firewall","attention" if fw and any(v is False for v in fw.values()) else "unknown" if fw is None or any(v is None for v in fw.values()) else "configured")
        self.put("lock",{"configured":"configured","not_enabled_by_policy":"attention","unknown":"unknown","unsupported":"unknown"}[lock])

    def actions(self):
        rec=self._records
        val=lambda key:rec[key].value if key in rec else None
        out=[]
        warning=tuple(k for k in ("message","link","warning_signs") if val(k) in ("review","reported"))
        if warning:
            out.append(Action("verify_request","Scam review","Stop before acting. Verify the sender through a known official channel.","scam","before_acting",warning))
        elif any(val(k)=="invalid" for k in ("message","link")):
            out.append(Action("unknown_input","Scam review","Input was not reviewed completely. Do not assume it is safe.","scam","review",tuple(k for k in ("message","link") if val(k)=="invalid")))
        if val("firewall") is None and val("lock") is None:
            out.append(Action("device_check","Device","Run optional local checks or review official security settings.","device","review",()))
        else:
            if val("firewall")=="attention":
                out.append(Action("firewall_review","Device","A firewall profile was observed not enabled. Review official settings.","device","review",("firewall",)))
            elif val("firewall") in (None,"unknown"):
                out.append(Action("firewall_unknown","Device","Some firewall settings were not verified. Review official security settings.","device","review",("firewall",) if "firewall" in rec else ()))
            if val("lock")!="configured":
                out.append(Action("lock_review","Device","Review screen-lock settings; the measured policy does not establish locking.","device","review",("lock",) if "lock" in rec else ()))
        if val("privacy")!="reviewed":
            out.append(Action("privacy_review","Privacy","Review remaining privacy and household safety items.","privacy","practice",("privacy",) if "privacy" in rec else ()))
        out.append(Action("restore_practice","Recovery","Practice restoring a harmless backup sample; keep a separate copy.","ready","practice",()))
        return tuple(out)

    def export_plan(self,path):
        # Render a fixed allowlisted projection only. No raw observations or timestamps.
        text="SECUREVAULT SENTINEL — SESSION ACTION PLAN\n\n"
        text+="Limited local observations and self-reports; not a security certification.\n\n"
        text+="\n".join(f"[ ] {a.title}: {a.instruction}" for a in self.actions())
        text+="\n\nNo raw input, individual policy values or personal identifiers included.\n"
        write_new(path,text.encode("utf8"))
