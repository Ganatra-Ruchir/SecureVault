"""Experimental 2-of-3 recovery for a separate encrypted backup payload.

Uses the SLIP-39 reference library, not custom secret-sharing arithmetic.
Shares are bearer secrets; two trustees can recover without the owner.
No vault master-key integration, trustee authentication, notification or delay.
"""
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

MAGIC=b"SV-GUARDIAN-RECOVERY-1\0"
LIMIT=16*1024*1024

def create_recovery(payload):
    from shamir_mnemonic import generate_mnemonics
    if type(payload) is not bytes or not 1<=len(payload)<=LIMIT:
        raise ValueError("Provide a bounded backup payload")
    key=os.urandom(32)
    nonce=os.urandom(12)
    shares=generate_mnemonics(1,[(2,3)],key)[0]
    archive=MAGIC+nonce+AESGCM(key).encrypt(nonce,payload,MAGIC)
    return archive,tuple(shares)

def restore_recovery(archive,shares):
    from shamir_mnemonic import combine_mnemonics,Share,MnemonicError
    if type(archive) is not bytes or not len(MAGIC)+29<=len(archive)<=LIMIT+len(MAGIC)+28 or not archive.startswith(MAGIC):
        raise ValueError("Unsupported recovery archive")
    if not isinstance(shares,(tuple,list)) or len(shares)!=2 or not all(isinstance(s,str) and 1<=len(s)<=512 for s in shares):
        raise ValueError("Exactly two distinct trustee shares required")
    # Reject arbitrary costly iteration exponents before reconstruction.
    try:
        decoded=[Share.from_mnemonic(s) for s in shares]
        if any(s.iteration_exponent>2 for s in decoded):
            raise ValueError("Unsupported recovery share work factor")
        key=combine_mnemonics(shares)
        if len(key)!=32: raise ValueError("Invalid recovery key")
        offset=len(MAGIC)
        return AESGCM(key).decrypt(archive[offset:offset+12],archive[offset+12:],MAGIC)
    except (MnemonicError,InvalidTag) as exc:
        raise ValueError("Recovery shares or archive failed authentication") from exc
