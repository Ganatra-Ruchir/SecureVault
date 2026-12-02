"""Personal digital safety planning: fixed guidance, no personal identifiers.

Checkmarks are self-reported, not verified settings or security scores.
No account access, device control, network, tracking, credentials or codes.
"""
from case_intelligence import write_new

SOURCES={
    "phone":"https://consumer.ftc.gov/articles/how-protect-your-phone-hackers",
    "android":"https://support.google.com/android/answer/6160491",
    "account":"https://consumer.ftc.gov/consumer-alerts/2024/10/email-or-social-media-hacked-heres-what-do",
}
SCENARIOS={
    "prepare":("Prepare before something goes wrong",(
        ("backup","Back up important files and photos","Use a trusted backup location separate from your everyday device. Restore a harmless sample file to test it.","phone"),
        ("screen","Enable a strong screen lock","Use device settings to enable a PIN or password and automatic locking.","phone"),
        ("updates","Install device and app updates","Enable automatic updates where supported.","phone"),
        ("recovery","Review account recovery options","Check recovery settings on your own accounts. Keep recovery material securely offline; never enter it here.","account"),
        ("mfa","Turn on extra sign-in verification","Enable MFA using official account settings. Keep an independent recovery method available.","account"),
        ("lost","Learn the official lost-device procedure","Check the device maker's instructions before an emergency. Do not erase a device as a practice exercise.","android"),
    )),
    "phone":("My phone is missing",(
        ("safe","Prioritize your physical safety","Do not confront someone or travel to an unsafe location to retrieve a phone. Use a trusted device.","phone"),
        ("lock","Use official lost-device support","Use your own device maker's service to mark the phone lost or lock it if available. Do not use links sent by strangers.","android"),
        ("carrier","Contact your mobile carrier","Use its official support channel to secure your mobile line and discuss replacement options.","phone"),
        ("accounts","Protect important accounts","From a trusted device, use official account settings or recovery pages. Review sessions and recovery settings.","account"),
        ("payments","Contact your bank if payments may be exposed","Use verified contact details and follow the bank's guidance. Never give an OTP to a caller.","phone"),
        ("restore","Review backups and replacement options","Before any irreversible erase, understand the consequences and check available backups. This app cannot erase or locate a device.","android"),
    )),
    "account":("I think my account was taken over",(
        ("safe","Use a trusted device and official website","Avoid unsolicited recovery links or anyone asking for codes or money.","account"),
        ("recover","Follow the provider's own account recovery","If locked out, use the official recovery process for your own account.","account"),
        ("password","Change the affected password after regaining access","Choose a unique password and change other accounts where it was reused.","account"),
        ("sessions","Review active sessions and settings","Follow provider guidance to sign out unfamiliar sessions and check recovery information.","account"),
        ("mfa","Set up extra sign-in verification","Use official settings; never disclose verification codes.","account"),
        ("warn","Warn contacts and review suspicious activity","If relevant, tell contacts not to trust unexpected messages sent from the account; contact financial providers if needed.","account"),
    )),
    "computer":("My computer failed or files are missing",(
        ("stop","Avoid actions that could overwrite missing files","If data is important, stop unnecessary writes and seek qualified recovery help. Do not install unfamiliar recovery tools.","phone"),
        ("backup","Find your trusted backup copy","Use the backup provider's official instructions. Keep the original backup untouched.","phone"),
        ("sample","Restore a harmless sample into a separate location","Check that the recovered copy opens before restoring more files.","phone"),
        ("compare","Check important documents against known-good copies","Use the separate Integrity workspace if you already have a trusted baseline. Matching bytes alone do not prove safety.","phone"),
        ("recovery","Recover access using official account support","If access was lost, use your own account provider's recovery procedure.","account"),
        ("future","Set up and test a separate backup","After recovery, create and test a backup on a trusted separate location.","phone"),
    )),
}


def checklist(scenario, completed=()):
    if not isinstance(scenario,str) or scenario not in SCENARIOS:
        raise ValueError("Unknown situation")
    if not isinstance(completed,(list,tuple,set,frozenset)) or any(not isinstance(x,str) for x in completed):
        raise ValueError("Invalid checklist")
    name,steps=SCENARIOS[scenario]
    allowed={step[0] for step in steps}
    done=set(completed)
    if not done<=allowed:
        raise ValueError("Unknown checklist item")
    rows=[{"id":key,"title":title,"action":action,"source":SOURCES[source],"done":key in done}
          for key,title,action,source in steps]
    return {"scenario":scenario,"title":name,"steps":rows,"completed":len(done),"total":len(rows),
            "next":next((row for row in rows if not row["done"]),None),
            "limitation":"Self-reported checklist only. Completion does not establish safety or account recovery."}


def plan_text(scenario):
    """Generic portable instructions only, never export personal progress."""
    model=checklist(scenario)
    lines=["SECUREVAULT READY",model["title"],"",
           "Keep this generic checklist accessible from a separate trusted device.",
           "Do not write passwords, verification codes, account identifiers or personal details here.",""]
    for i,row in enumerate(model["steps"],1):
        lines.extend([f"[ ] {i}. {row['title']}",f"    {row['action']}",""])
    lines.extend(["OFFICIAL REFERENCE MATERIAL",*sorted({row["source"] for row in model["steps"]}),
                  "",model["limitation"],"This tool never changes devices or accounts."])
    return "\n".join(lines)+"\n"


def export_plan(path,scenario):
    write_new(path,plan_text(scenario).encode("utf8"))
