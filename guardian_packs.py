"""Offline Ed25519 threat-pack validation; caller provides a trusted public key.

A signature is not evidence that indicators are correct. Caller must persist
the minimum accepted version in a trusted store; this module has no witness.
"""
import json
import re
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

MAX_BYTES = 1024 * 1024
DOMAIN = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
HEADER = re.compile(r"[A-Z0-9]{6}\Z")
FIELDS = {"schema", "version", "expires", "domains", "sender_headers"}


def unique(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("Duplicate field")
        out[k] = v
    return out


def verify_pack(raw, signature, public_key, minimum_version, now=None):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_BYTES or type(signature) is not bytes or len(signature) != 64 or type(public_key) is not bytes or len(public_key) != 32:
        raise ValueError("Invalid pack envelope")
    if type(minimum_version) is not int or minimum_version < 0:
        raise ValueError("Invalid trusted version floor")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, b"SecureVault/Guardian/threat-pack/v1\0" + raw)
    except InvalidSignature as exc:
        raise ValueError("Pack signature rejected") from exc
    pack = json.loads(raw.decode("utf8"), object_pairs_hook=unique, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Invalid number")))
    if not isinstance(pack, dict) or set(pack) != FIELDS or type(pack["schema"]) is not int or pack["schema"] != 1:
        raise ValueError("Unsupported pack schema")
    if type(pack["version"]) is not int or not minimum_version <= pack["version"] <= 2**63-1:
        raise ValueError("Pack rollback or invalid version")
    if not isinstance(pack["expires"], str):
        raise ValueError("Invalid expiry")
    expiry = datetime.fromisoformat(pack["expires"])
    now = datetime.now(timezone.utc) if now is None else now
    if expiry.tzinfo is None or now.tzinfo is None or expiry <= now:
        raise ValueError("Expired or ambiguous pack")
    for name, regex in (("domains", DOMAIN), ("sender_headers", HEADER)):
        values = pack[name]
        if not isinstance(values, list) or len(values) > 20000 or not all(isinstance(v, str) and regex.fullmatch(v) for v in values) or len(set(values)) != len(values):
            raise ValueError("Invalid or duplicate pack indicators")
    return {"version": pack["version"], "expires": expiry.isoformat(),
            "domains": frozenset(pack["domains"]), "sender_headers": frozenset(pack["sender_headers"])}
