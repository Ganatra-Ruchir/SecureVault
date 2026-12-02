"""Explicit local safety checks. No network, secrets or device modifications."""
import hashlib
import os
import secrets
import sys
from pathlib import Path

from case_intelligence import write_new
from forensic_engine import _read_regular

POLICY_SOURCE="https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/interactive-logon-machine-inactivity-limit"
POLICY_KEY=r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
POLICY_NAME="InactivityTimeoutSecs"
MARKER=b"SecureVault Ready harmless backup drill v1\n"
SAMPLE_SIZE=len(MARKER)+64+1


def read_windows_policy():
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,POLICY_KEY,0,winreg.KEY_READ|getattr(winreg,"KEY_WOW64_64KEY",0)) as key:
        value,kind=winreg.QueryValueEx(key,POLICY_NAME)
        if kind!=winreg.REG_DWORD:
            raise ValueError("Unexpected policy type")
        return value


def lock_policy(platform=None,reader=read_windows_policy):
    """Read one documented local policy, not actual lock behavior."""
    platform=sys.platform if platform is None else platform
    if platform!="win32":
        return {"status":"unsupported","seconds":None}
    try:
        value=reader()
    except (OSError,ValueError,ImportError):
        return {"status":"unknown","seconds":None}
    if type(value) is not int or not 0<=value<=599940:
        return {"status":"unknown","seconds":None}
    return {"status":"configured" if value else "not_enabled_by_policy","seconds":value}


class RestoreDrill:
    """One session, one synthetic challenge; no backup provider access."""
    def __init__(self):
        self.expected=None
        self.original=None
        self.identity=None

    def create(self,path):
        p=Path(path).absolute()
        data=MARKER+secrets.token_hex(32).encode("ascii")+b"\n"
        write_new(p,data)
        info=p.stat()
        self.expected=hashlib.sha256(data).digest()
        self.original=p
        self.identity=(info.st_dev,info.st_ino)

    def verify(self,path):
        if self.expected is None:
            raise ValueError("Create a practice file first")
        p=Path(path).absolute()
        if p==self.original or p.is_symlink():
            return "original_or_alias"
        info=p.stat()
        if self.identity[1] and (info.st_dev,info.st_ino)==self.identity:
            return "original_or_alias"
        if self.original.exists() and os.path.samefile(p,self.original):
            return "original_or_alias"
        try:
            data=_read_regular(p,SAMPLE_SIZE)
        except (OSError,ValueError):
            return "unreadable"
        if len(data)!=SAMPLE_SIZE or not data.startswith(MARKER):
            return "different"
        return "match" if hashlib.sha256(data).digest()==self.expected else "different"
