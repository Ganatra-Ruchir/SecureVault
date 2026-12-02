"""Explicit portable encrypted document collections for personal emergency recovery.

No discovery, in-place encryption, original deletion, automatic opening or
remote access. All plaintext writes are separately authorized recovery output.
"""
import hashlib
import json
import os
import re
import struct
import tempfile
from pathlib import Path
from cryptography.fernet import InvalidToken
from case_archive import _key
from case_intelligence import canonical_bytes,write_new
from forensic_engine import _read_regular,_unique_object
from token_format import decrypt_canonical

MAGIC=b"SVXKIT1\x00"
MAX_ITEMS=30
MAX_ITEM=16*1024*1024
MAX_TOTAL=32*1024*1024
MAX_ARCHIVE=46*1024*1024
MAX_HEADER=16384
NAME=re.compile(r"[0-9]{2}-[A-Za-z0-9][A-Za-z0-9._ -]{0,99}\Z")


class PartialRecovery(OSError):
    def __init__(self,folder,verified,total):
        super().__init__("Recovery incomplete; inspect the new private folder")
        self.folder=folder
        self.verified=verified
        self.total=total


def safe_name(path,index):
    name=re.sub(r"[^A-Za-z0-9._ -]","_",Path(path).name).strip(" ._-")
    if not name or not name[0].isalnum():
        name="document"
    name=name[:100].rstrip(" .")
    return f"{index:02d}-{name}"


def _validate(payload):
    if len(payload)<4:
        raise ValueError("Invalid kit")
    n=struct.unpack(">I",payload[:4])[0]
    if not 0<n<=MAX_HEADER or len(payload)<4+n:
        raise ValueError("Invalid kit header")
    obj=json.loads(payload[4:4+n].decode("ascii"),object_pairs_hook=_unique_object)
    if not isinstance(obj,dict) or set(obj)!={"schema","items"} or obj["schema"]!="svx-kit-v1":
        raise ValueError("Invalid kit schema")
    items=obj["items"]
    if not isinstance(items,list) or not 1<=len(items)<=MAX_ITEMS:
        raise ValueError("Invalid item count")
    content=memoryview(payload)[4+n:]
    if len(content)>MAX_TOTAL:
        raise ValueError("Kit exceeds size limit")
    result=[]
    offset=0
    for i,row in enumerate(items,1):
        if not isinstance(row,dict) or set(row)!={"name","size","sha256"}:
            raise ValueError("Invalid document record")
        name,size=row["name"],row["size"]
        if not isinstance(name,str) or not NAME.fullmatch(name) or not name.startswith(f"{i:02d}-") or name.endswith((" ",".")):
            raise ValueError("Invalid portable filename")
        if type(size) is not int or not 0<=size<=MAX_ITEM or offset+size>len(content):
            raise ValueError("Invalid document size")
        data=content[offset:offset+size]
        if row["sha256"]!=hashlib.sha256(data).hexdigest():
            raise ValueError("Document integrity check failed")
        result.append((row,data))
        offset+=size
    if offset!=len(content):
        raise ValueError("Unexpected trailing kit data")
    return result


def _open(path,password):
    raw=_read_regular(path,MAX_ARCHIVE)
    n=len(MAGIC)
    if not raw.startswith(MAGIC) or len(raw)<=n+16:
        raise ValueError("Unsupported emergency kit")
    try:
        return _validate(decrypt_canonical(_key(password,raw[n:n+16]),raw[n+16:]))
    except (InvalidToken,UnicodeError,RecursionError,OverflowError) as exc:
        raise ValueError("Kit authentication failed") from exc


def _publish(path,items,password):
    header=canonical_bytes({"schema":"svx-kit-v1","items":[row for row,_ in items]})
    payload=struct.pack(">I",len(header))+header+b"".join(data for _,data in items)
    _validate(payload)
    salt=os.urandom(16)
    blob=MAGIC+salt+_key(password,salt).encrypt(payload)
    if len(blob)>MAX_ARCHIVE:
        raise ValueError("Kit exceeds archive limit")
    write_new(path,blob)
    if _read_regular(path,MAX_ARCHIVE)!=blob:
        raise OSError("Kit published but readback not verified")
    return {"count":len(items),"bytes":sum(row["size"] for row,_ in items)}


def create_kit(paths,destination,password):
    if not isinstance(paths,(list,tuple)) or not 1<=len(paths)<=MAX_ITEMS:
        raise ValueError("Select 1 to 30 documents")
    dest=Path(destination)
    if dest.exists() or dest.is_symlink():
        raise FileExistsError("Choose a new kit filename")
    items=[]
    total=0
    selected=[]
    for i,path in enumerate(paths,1):
        p=Path(path)
        if any(os.path.samefile(p,old) for old in selected):
            raise ValueError("Duplicate selected file")
        data=_read_regular(p,min(MAX_ITEM,MAX_TOTAL-total))
        total+=len(data)
        selected.append(p)
        items.append(({"name":safe_name(p,i),"size":len(data),"sha256":hashlib.sha256(data).hexdigest()},data))
    return _publish(dest,items,password)


def inspect_kit(path,password):
    items=_open(path,password)
    return [{"name":row["name"],"size":row["size"]} for row,_ in items]


def rekey_kit(source,destination,old_password,new_password):
    """Authenticate old kit, publish a new kit; old copy remains readable."""
    items=_open(source,old_password)
    return _publish(destination,items,new_password)


def recover_kit(source,parent,password):
    """Validate the entire kit before creating any plaintext output.

    Creates a fresh directory in the explicitly selected private parent. On
    partial failure never silently deletes output; report verified count.
    """
    items=_open(source,password)
    parent=Path(parent)
    if not parent.is_dir() or parent.is_symlink():
        raise ValueError("Select a trusted existing private directory")
    folder=Path(tempfile.mkdtemp(prefix="SecureVault-recovered-",dir=parent))
    verified=0
    try:
        for row,data in items:
            target=folder/row["name"]
            write_new(target,data)
            if _read_regular(target,MAX_ITEM)!=data:
                raise OSError("Recovered copy readback failed")
            verified+=1
    except (OSError,ValueError,TypeError) as exc:
        raise PartialRecovery(folder,verified,len(items)) from exc
    return {"folder":folder,"verified":verified,"total":len(items)}
