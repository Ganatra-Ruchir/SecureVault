"""Reject noncanonical Fernet framing before normal library authentication."""
import base64
import binascii
from cryptography.fernet import InvalidToken


def decrypt_canonical(cipher,token):
    if not isinstance(token,bytes):
        raise InvalidToken
    try:
        decoded=base64.b64decode(token,altchars=b"-_",validate=True)
    except (ValueError,binascii.Error) as exc:
        raise InvalidToken from exc
    if base64.urlsafe_b64encode(decoded)!=token:
        raise InvalidToken
    return cipher.decrypt(token)
