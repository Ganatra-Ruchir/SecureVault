"""Standalone authenticated, encrypted case snapshots. No credential vault access."""
import base64
from token_format import decrypt_canonical
import json
import os

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from case_intelligence import normalize_case, canonical_bytes, write_new
from forensic_engine import _read_regular, _unique_object

MAGIC=b"SVXCASE1\x00"
LIMIT=4*1024*1024


def _key(password,salt):
    if not isinstance(password,str) or len(password)<15 or len(password)>1024:
        raise ValueError("Use an independent case passphrase of 15–1024 characters")
    return Fernet(base64.urlsafe_b64encode(PBKDF2HMAC(
        algorithm=hashes.SHA256(),length=32,salt=salt,iterations=600000
    ).derive(password.encode("utf8"))))


def save_case(path,case,password):
    clean=normalize_case(case)
    salt=os.urandom(16)
    blob=MAGIC+salt+_key(password,salt).encrypt(canonical_bytes(clean))
    if len(blob)>LIMIT:
        raise ValueError("Case exceeds archive limit")
    write_new(path,blob)


def open_case(path,password):
    blob=_read_regular(path,LIMIT)
    if not blob.startswith(MAGIC) or len(blob)<=len(MAGIC)+16:
        raise ValueError("Unsupported case archive")
    start=len(MAGIC)
    try:
        payload=decrypt_canonical(_key(password,blob[start:start+16]),blob[start+16:])
        return normalize_case(json.loads(payload.decode("ascii"),object_pairs_hook=_unique_object))
    except (InvalidToken,UnicodeError,RecursionError,OverflowError) as exc:
        raise ValueError("Archive authentication or validation failed") from exc
