"""Validate a portable bundle's generated SHA-256 manifest (integrity only)."""
import hashlib
import json
import re
import sys
from pathlib import Path, PurePosixPath


def verify_bundle(directory):
    root=Path(directory)
    manifest=root/"SHA256SUMS.txt"
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("Missing regular checksum manifest")
    if manifest.stat().st_size>2*1024*1024:
        raise ValueError("Manifest too large")
    expected={}
    for line in manifest.read_text(encoding="utf-8-sig").splitlines():
        digest,sep,name=line.partition("  ")
        name=name.replace("\\","/")
        path=PurePosixPath(name)
        if not sep or not re.fullmatch(r"[a-fA-F0-9]{64}",digest) or not name or path.is_absolute() or ":" in name or ".." in path.parts or str(path)!=name:
            raise ValueError("Invalid manifest line")
        if name in expected or name=="SHA256SUMS.txt":
            raise ValueError("Duplicate or self-referential manifest")
        expected[name]=digest.lower()
    actual={}
    for p in root.rglob("*"):
        if p.is_symlink():
            raise ValueError("Symlinks unsupported")
        if p.is_file() and p!=manifest:
            actual[p.relative_to(root).as_posix()]=p
    if not expected or set(actual)!=set(expected):
        raise ValueError("Missing or unexpected files")
    for name,p in actual.items():
        with p.open("rb") as stream:
            got=hashlib.file_digest(stream,"sha256").hexdigest()
        if got!=expected[name]:
            raise ValueError("Checksum mismatch")
    return {"verified_files":len(actual),"scope":"integrity against bundled manifest, not trusted publisher authenticity"}


if __name__=="__main__":
    if len(sys.argv)!=2:
        raise SystemExit("Specify one local bundle directory")
    print(json.dumps(verify_bundle(sys.argv[1])))
