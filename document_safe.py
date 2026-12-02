"""Explicit single-document encrypted envelopes for personal backup.

Never discovers files, encrypts in place, deletes originals, executes content,
or chooses recovery destinations automatically. Each envelope is independent.
"""
import hashlib
import json
import os
import struct
from pathlib import Path

from cryptography.fernet import InvalidToken
from case_archive import _key
from case_intelligence import canonical_bytes,write_new
from forensic_engine import _read_regular,_unique_object
from token_format import decrypt_canonical

MAGIC=b"SVXFILE1\x00"
MAX_DOCUMENT=16*1024*1024
MAX_ENVELOPE=24*1024*1024
MAX_HEADER=1024


def _unpack(payload):
    if len(payload)<4:
        raise ValueError("Invalid document envelope")
    length=struct.unpack(">I",payload[:4])[0]
    if not 0<length<=MAX_HEADER or len(payload)<4+length:
        raise ValueError("Invalid document header")
    header=json.loads(payload[4:4+length].decode("ascii"),object_pairs_hook=_unique_object)
    data=payload[4+length:]
    if not isinstance(header,dict) or set(header)!={"schema","size","sha256"} or header["schema"]!="svx-document-v1":
        raise ValueError("Invalid document metadata")
    if type(header["size"]) is not int or not 0<=header["size"]<=MAX_DOCUMENT or len(data)!=header["size"]:
        raise ValueError("Document size mismatch")
    if header["sha256"]!=hashlib.sha256(data).hexdigest():
        raise ValueError("Document digest mismatch")
    return header,data


def _open(source,password):
    raw=_read_regular(source,MAX_ENVELOPE)
    n=len(MAGIC)
    if not raw.startswith(MAGIC) or len(raw)<=n+16:
        raise ValueError("Unsupported document envelope")
    try:
        payload=decrypt_canonical(_key(password,raw[n:n+16]),raw[n+16:])
        return _unpack(payload)
    except (InvalidToken,UnicodeError,RecursionError,OverflowError) as exc:
        raise ValueError("Document authentication failed") from exc


def protect(source,destination,password):
    """Create a new authenticated encrypted copy, preserving original bytes."""
    source=Path(source)
    destination=Path(destination)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("Choose a new destination")
    data=_read_regular(source,MAX_DOCUMENT)
    header={"schema":"svx-document-v1","size":len(data),"sha256":hashlib.sha256(data).hexdigest()}
    metadata=canonical_bytes(header)
    salt=os.urandom(16)
    blob=MAGIC+salt+_key(password,salt).encrypt(struct.pack(">I",len(metadata))+metadata+data)
    if len(blob)>MAX_ENVELOPE:
        raise ValueError("Encrypted envelope too large")
    write_new(destination,blob)
    if _read_regular(destination,MAX_ENVELOPE)!=blob:
        raise OSError("Envelope created but readback not verified")
    return {"size":len(data),"status":"protected_copy"}


def verify(source,password):
    header,_=_open(source,password)
    return {"size":header["size"],"status":"authenticated"}


def recover(source,destination,password):
    """Authenticate before output, recover to one new explicitly chosen file."""
    destination=Path(destination)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("Choose a new destination")
    header,data=_open(source,password)
    write_new(destination,data)
    if _read_regular(destination,MAX_DOCUMENT)!=data:
        raise OSError("Recovery file created but readback not verified")
    return {"size":header["size"],"status":"recovered_copy"}
