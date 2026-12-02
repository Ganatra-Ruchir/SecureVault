"""Signed checkpoint comparison for offline encrypted snapshot exchange.

The expected witness public key and latest sequence must be retained independently
of the vault being checked. No automatic trust on first use, no network or merge.
"""
import hashlib
import json
import re
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

DOMAIN=b"SecureVault/Guardian/external-witness/v1\0"
HEX=re.compile(r"[0-9a-f]{64}\Z")
ID=re.compile(r"[0-9a-f]{32}\Z")

def canonical(vault_id,sequence,snapshot_sha256,parent_sha256):
    if not isinstance(vault_id,str) or not ID.fullmatch(vault_id) or type(sequence) is not int or not 1<=sequence<=2**63-1:
        raise ValueError("Invalid checkpoint identity or sequence")
    if not all(isinstance(x,str) and HEX.fullmatch(x) for x in (snapshot_sha256,parent_sha256)):
        raise ValueError("Invalid digest")
    return json.dumps({"vault_id":vault_id,"sequence":sequence,"snapshot":snapshot_sha256,"parent":parent_sha256},sort_keys=True,separators=(",",":")).encode("ascii")

def sign_checkpoint(private_key,vault_id,sequence,snapshot,parent):
    if not isinstance(private_key,Ed25519PrivateKey): raise ValueError("Supply an independent witness key")
    return private_key.sign(DOMAIN+canonical(vault_id,sequence,snapshot,parent))

def verify_checkpoint(public_key,signature,vault_id,sequence,snapshot,parent,*,trusted_sequence,trusted_snapshot,actual_snapshot):
    if not isinstance(public_key,Ed25519PublicKey) or type(trusted_sequence) is not int or not 1<=trusted_sequence<=2**63-1:
        raise ValueError("Independent trust state required")
    if not isinstance(trusted_snapshot,str) or not HEX.fullmatch(trusted_snapshot) or not isinstance(actual_snapshot,str) or not HEX.fullmatch(actual_snapshot):
        raise ValueError("Invalid trusted or observed digest")
    try: public_key.verify(signature,DOMAIN+canonical(vault_id,sequence,snapshot,parent))
    except InvalidSignature as exc: raise ValueError("Witness signature rejected") from exc
    if actual_snapshot!=snapshot: return "snapshot_mismatch"
    if sequence<trusted_sequence: return "rollback"
    if sequence==trusted_sequence: return "current" if snapshot==trusted_snapshot else "conflict"
    if sequence==trusted_sequence+1 and parent==trusted_snapshot: return "next"
    return "unverified_history"

def exchange_decision(local,remote,common):
    if not all(isinstance(x,str) and HEX.fullmatch(x) for x in (local,remote,common)):
        raise ValueError("Use authenticated snapshot digests only")
    if local==remote: return "identical"
    if local==common: return "remote_changed"
    if remote==common: return "local_changed"
    return "conflict_preserve_both"
