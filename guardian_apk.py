"""Bounded static inspection of a user-selected APK. Never install or execute it.

ZIP structure only; binary Android manifests and APK signing blocks require
Android's SDK verifier. No clean/malicious verdict is issued.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import stat
import zipfile
import xml.etree.ElementTree as ET

MAX_APK=256*1024*1024
MAX_ENTRIES=10000
MAX_MANIFEST=256*1024
ANDROID="{http://schemas.android.com/apk/res/android}"
SENSITIVE={
    "android.permission.READ_SMS","android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS","android.permission.READ_CONTACTS",
    "android.permission.RECORD_AUDIO","android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION","android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES","android.permission.QUERY_ALL_PACKAGES",
    "android.permission.READ_CALL_LOG","android.permission.MANAGE_EXTERNAL_STORAGE",
}

def inspect(path):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or not 1<=path.stat().st_size<=MAX_APK:
        raise ValueError("Select a regular APK up to 256 MiB")
    with path.open("rb") as f:
        start=f.seek(0,2)
        if not 1<=start<=MAX_APK: raise ValueError("APK size changed")
        f.seek(0)
        h=hashlib.sha256()
        while block:=f.read(1024*1024): h.update(block)
        f.seek(0)
        with zipfile.ZipFile(f) as z:
            entries=z.infolist()
            if not 1<=len(entries)<=MAX_ENTRIES: raise ValueError("Unsupported entry count")
            names=set(); findings=set(); expanded=0
            for e in entries:
                name=e.filename
                if name in names or len(name)>1024 or any(ord(c)<32 for c in name):
                    raise ValueError("Duplicate or invalid archive name")
                names.add(name)
                p=PurePosixPath(name)
                if p.is_absolute() or ".." in p.parts or "\\" in name or ":" in name or stat.S_ISLNK(e.external_attr>>16):
                    findings.add("Suspicious archive path or symbolic link")
                if e.flag_bits&1: findings.add("Encrypted ZIP entry")
                expanded+=e.file_size
                if e.file_size>10*1024*1024 and e.file_size>max(e.compress_size,1)*200:
                    findings.add("High compression ratio")
            if expanded>2*1024*1024*1024: findings.add("Large expanded archive")
            if "AndroidManifest.xml" not in names: raise ValueError("Android manifest absent")
            manifest=z.getinfo("AndroidManifest.xml")
            permissions=None; package=None
            if manifest.file_size<=MAX_MANIFEST and not manifest.flag_bits&1:
                with z.open(manifest) as stream: raw=stream.read(MAX_MANIFEST+1)
                if len(raw)<=MAX_MANIFEST and raw.lstrip().startswith(b"<") and b"<!" not in raw:
                    try:
                        root=ET.fromstring(raw)
                        if root.tag=="manifest":
                            permissions=sorted({p.get(ANDROID+"name") for p in root if p.tag in ("uses-permission","uses-permission-sdk-23") and p.get(ANDROID+"name")})
                            package=root.get("package")
                    except ET.ParseError: pass
            if permissions is None: findings.add("Manifest permission analysis unavailable; binary manifest requires Android tooling")
            else:
                if set(permissions)&SENSITIVE: findings.add("Sensitive permissions declared; inspect purpose and necessity")
            native=sum(n.startswith("lib/") and n.endswith(".so") for n in names)
            dex=sum(n.startswith("classes") and n.endswith(".dex") for n in names)
            return {"sha256":h.hexdigest(),"entries":len(names),"package":package,
                    "manifest_permissions":permissions,"sensitive_permissions":None if permissions is None else sorted(set(permissions)&SENSITIVE),
                    "dex_files":dex,"native_libraries":native,"findings":sorted(findings),
                    "signature_status":"not verified",
                    "limitation":"Static ZIP review only. No malware verdict, signer trust, runtime analysis or binary manifest verification."}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("apk");a=p.parse_args()
    print(json.dumps(inspect(a.apk),indent=2))
