"""Consent-based, local-only consumer safety checks. Never visit a supplied URL."""
import ipaddress
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit
from ready_checks import lock_policy

FTC="https://consumer.ftc.gov/articles/how-recognize-avoid-phishing-scams"
PRIVACY="https://support.microsoft.com/en-us/windows/privacy/windows-privacy-settings-that-apps-use"
FIREWALL="https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallprofile"
FLAGS={
    "urgent":"Unexpected urgency, threats or pressure",
    "secret":"Request for a password, OTP or recovery code",
    "payment":"Unexpected payment or money transfer request",
    "install":"Request to install software or allow remote access",
    "sender":"Unexpected message or unfamiliar sender",
}


def link_review(value):
    """Return indicators only, not the hostname, query, path or verdict."""
    if not isinstance(value,str) or not 1<=len(value)<=2048 or any(c.isspace() or ord(c)<32 or ord(c)==127 for c in value):
        return {"status":"invalid","indicators":["Enter one complete HTTP or HTTPS URL without spaces."]}
    try:
        p=urlsplit(value)
        host=p.hostname
        if p.scheme not in ("https","http") or not host or "\\" in value:
            raise ValueError
        port=p.port
        ascii_host=host.encode("idna").decode("ascii")
        if len(ascii_host)>253 or "%" in host:
            raise ValueError
        flags=[]
        if p.scheme=="http":
            flags.append("Unencrypted HTTP scheme")
        if p.username is not None or p.password is not None:
            flags.append("URL contains user information before the host")
        try:
            ipaddress.ip_address(host)
            flags.append("Numeric IP address instead of a familiar domain")
        except ValueError:
            if not all(re.fullmatch(r"[a-zA-Z0-9-]{1,63}",label) for label in ascii_host.rstrip(".").split(".")):
                raise ValueError
            if any(label.startswith("xn--") for label in ascii_host.lower().split(".")) or not host.isascii():
                flags.append("Internationalized hostname: verify spelling independently")
        if port is not None and port not in (80,443):
            flags.append("Nonstandard port")
        return {"status":"review" if flags else "inconclusive","indicators":flags}
    except (ValueError,UnicodeError):
        return {"status":"invalid","indicators":["Unsupported or ambiguous URL format."]}


def scam_review(selected):
    if not isinstance(selected,(list,tuple,set)) or any(not isinstance(x,str) or x not in FLAGS for x in selected):
        raise ValueError("Unknown warning sign")
    return {"selected":len(set(selected)),
            "action":"Stop and independently contact the organization using a known official channel." if selected else "No selected signs do not establish trust. Verify the sender independently before acting.",
            "source":FTC}


def parse_firewall(raw):
    if not isinstance(raw,str) or len(raw)>4096:
        raise ValueError("Unexpected policy response")
    rows=json.loads(raw)
    if not isinstance(rows,list) or len(rows)!=3:
        raise ValueError("Expected three profile records")
    out={}
    for row in rows:
        if not isinstance(row,dict) or set(row)!={"Name","Enabled"} or row["Name"] not in ("Domain","Private","Public") or row["Name"] in out or type(row["Enabled"]) is not bool:
            raise ValueError("Unexpected policy fields")
        out[row["Name"]]=row["Enabled"]
    return out


def read_firewall():
    """Fixed local Windows query, no user input, no remote sessions or changes."""
    system=Path(os.environ.get("SystemRoot",r"C:\Windows"))
    if not system.is_absolute():
        raise ValueError("Missing Windows system directory")
    exe=system/"System32"/"WindowsPowerShell"/"v1.0"/"powershell.exe"
    command="Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object { [PSCustomObject]@{Name=[string]$_.Name;Enabled=([string]$_.Enabled -eq 'True')} } | ConvertTo-Json -Compress"
    result=subprocess.run([str(exe),"-NoLogo","-NoProfile","-NonInteractive","-Command",command],
                          capture_output=True,text=True,timeout=8,check=True,
                          creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
    return parse_firewall(result.stdout)


def device_review(platform=None,firewall_reader=read_firewall,lock_reader=lock_policy):
    platform=sys.platform if platform is None else platform
    if platform!="win32":
        return {"firewall":None,"lock":{"status":"unsupported","seconds":None}}
    try:
        profiles=firewall_reader()
        if set(profiles)!={"Domain","Private","Public"} or any(type(x) is not bool for x in profiles.values()):
            raise ValueError("Invalid profile response")
    except (OSError,ValueError,TypeError,subprocess.SubprocessError):
        profiles=None
    return {"firewall":profiles,"lock":lock_reader()}


PRIVACY_STEPS=(
    ("Camera and microphone","Review app permissions in device settings; keep only access you need."),
    ("Location","Review which apps and sites can use your location."),
    ("Browser site permissions","Review notification, camera and microphone permissions in your browser settings."),
    ("App updates","Use official app and operating system update settings."),
    ("Shared accounts","Use separate accounts for family members where possible; never share verification codes."),
    ("Emergency plan","Keep a generic emergency checklist on a separate trusted device."),
)
