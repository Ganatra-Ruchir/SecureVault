"""Offline household preparedness exercises, not account access simulation.

Only generic self-assessed capabilities; no account identifiers, secrets,
dependency graphs, attack paths, or automatic recovery. All scenarios use
fixed conservative rules and distinguish missing information from gaps.
"""
from case_intelligence import write_new

QUESTIONS=(
    ("backup","Separate backup","I have a separate copy of important files."),
    ("restore","Restore practice","I have restored and opened a harmless sample."),
    ("kit","Portable documents","I have a usable copy of essential documents outside my usual device."),
    ("support","Official help","I know how to find official support from another trusted device."),
    ("trusted","Trusted alternative","I can access another trusted device in an emergency."),
    ("plan","Offline plan","I have a general emergency plan available without my usual device."),
)
SCENARIOS={
    "device":("Main device unavailable",("trusted","support","backup","restore","plan")),
    "files":("Important files unavailable",("backup","restore","kit","plan")),
    "travel":("Away from home without my usual device",("trusted","support","kit","plan")),
    "disruption":("Home equipment unavailable",("trusted","backup","restore","kit","plan","support")),
}
ACTIONS={
    "backup":"Make a separate backup using a trusted service or drive.",
    "restore":"Practice restoring a harmless sample into a separate folder.",
    "kit":"Create and authenticate a portable encrypted document kit.",
    "support":"Find official provider support instructions on a trusted device.",
    "trusted":"Arrange a trusted alternative device without sharing account secrets.",
    "plan":"Keep a generic emergency checklist available offline.",
}
ANSWERS=("yes","no","unknown")
LIMITATION="Self-assessed preparedness only. The exercise does not verify access, backup completeness, or account recovery."


def evaluate(answers,scenario):
    if not isinstance(answers,dict) or set(answers)!={x[0] for x in QUESTIONS}:
        raise ValueError("Answer each generic preparedness question")
    if any(not isinstance(v,str) or v not in ANSWERS for v in answers.values()):
        raise ValueError("Unsupported answer")
    if not isinstance(scenario,str) or scenario not in SCENARIOS:
        raise ValueError("Unsupported exercise")
    title,required=SCENARIOS[scenario]
    rows=[]
    for key in required:
        value=answers[key]
        rows.append({"id":key,"label":next(q[1] for q in QUESTIONS if q[0]==key),
                     "status":{"yes":"reported_ready","no":"needs_practice","unknown":"not_confirmed"}[value],
                     "action":ACTIONS[key]})
    counts={s:sum(r["status"]==s for r in rows) for s in ("reported_ready","needs_practice","not_confirmed")}
    return {"title":title,"rows":rows,"counts":counts,"limitation":LIMITATION}


def export_generic(path,scenario):
    """Print a blank scenario-specific practice plan, never actual responses."""
    if scenario not in SCENARIOS:
        raise ValueError("Unsupported exercise")
    title,required=SCENARIOS[scenario]
    text="SECUREVAULT — RECOVERY REHEARSAL\n"+title+"\n\n"
    text+="Practice safely before an emergency. Do not sign out, erase a device, disable security or disclose secrets to simulate a problem.\n\n"
    text+="\n".join("[ ] "+ACTIONS[key] for key in required)
    text+="\n\n"+LIMITATION+"\nNo personal answers included.\n"
    write_new(path,text.encode("utf8"))
