"""Local encrypted credential storage using Fernet; no networking."""
import base64
from token_format import decrypt_canonical
import copy
import errno
import json
import os
import math
from durable_storage import publish, PublicationUncertain
import stat
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"SV2\x00"
MAGIC_V3 = b"SV3\x00"
STANDALONE = (MAGIC, MAGIC_V3)
SALT_SIZE = 16
MAX_BYTES = 16 * 1024 * 1024
LEGACY_ITERATIONS = 480000
NEW_ITERATIONS = 600000


def _now():
    return datetime.now(timezone.utc).isoformat()


def _read(path, limit=MAX_BYTES):
    if path.is_symlink():
        raise OSError("Symbolic links are not supported for vault files")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            raise ValueError("Expected a bounded regular vault file")
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        if len(data) > limit or len(data) != before.st_size or (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("Vault changed while reading or exceeds limit")
    return data


def _unique_fields(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("Duplicate vault field")
        out[key] = value
    return out


def _reject_constant(value):
    raise ValueError("Non-finite JSON number")


def _finite_float(value):
    result=float(value)
    if not math.isfinite(result):
        raise ValueError("Non-finite JSON number")
    return result


def _decode(fernet, token):
    return _validate(json.loads(decrypt_canonical(fernet,token).decode("utf-8"),
                                object_pairs_hook=_unique_fields,
                                parse_constant=_reject_constant,parse_float=_finite_float))


def _validate(data):
    if not isinstance(data, dict) or not isinstance(data.get("created"), str):
        raise ValueError("Invalid vault structure")
    entries = data.get("passwords")
    if not isinstance(entries, dict):
        raise ValueError("Invalid vault entries")
    for service, entry in entries.items():
        if not isinstance(service, str) or not isinstance(entry, dict):
            raise ValueError("Invalid credential record")
        if not all(isinstance(entry.get(key), str) for key in ("username", "password", "added")):
            raise ValueError("Invalid credential fields")
        if "category" in entry and not isinstance(entry["category"], str):
            raise ValueError("Invalid category")
    return data


@contextmanager
def _writer_lock(path):
    """Cooperating processes lock the same persistent sidecar, never unlink it."""
    sidecar = path.with_name(path.name + ".lock")
    if sidecar.is_symlink():
        raise OSError("Symbolic lock files are unsupported")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(sidecar, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("Lock sidecar must be a regular file")
        if os.name == "nt":
            import msvcrt
            # Windows supports locking a byte beyond EOF.
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                raise RuntimeError("Another writer is busy") from exc
        elif os.name == "posix":
            import fcntl
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EAGAIN):
                    raise RuntimeError("Another writer is busy") from exc
                raise
        else:
            raise OSError("Unsupported locking platform")
        yield
    finally:
        # Closing the descriptor releases the OS lock, including on failure.
        os.close(fd)


class SecureVault:
    """One local writer at a time. Always check unlock's return value."""

    def __init__(self, vault_file="vault.enc", legacy_salt_file="vault.salt"):
        self.vault_file = Path(vault_file).absolute()
        self.salt_file = Path(legacy_salt_file).absolute()
        self.lock()

    @property
    def is_unlocked(self):
        return self._fernet is not None

    def lock(self):
        # Drop references, not a guarantee of secure memory erasure in Python.
        self._fernet = None
        self._data = {}
        self._prefix = b""
        self._snapshot = None
        self._legacy_salt = None

    def _require_unlocked(self):
        if not self.is_unlocked:
            raise PermissionError("Vault is locked")

    def _derive_key(self, password, salt, iterations=LEGACY_ITERATIONS):
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations
        )
        return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))

    def _cipher(self, password, prefix, legacy_salt=None):
        if not isinstance(password,str) or len(password)>1024:
            raise ValueError("Invalid passphrase")
        if prefix.startswith(MAGIC_V3):
            salt=prefix[len(MAGIC_V3):]
            if len(salt)!=SALT_SIZE:
                raise ValueError("Invalid SV3 salt")
            # RFC 9106 second recommended profile. Fixed version parameters;
            # never trust file-supplied memory or work factors.
            try:
                key=Argon2id(salt=salt,length=32,iterations=3,lanes=4,
                             memory_cost=64*1024,ad=b"SecureVault-SV3").derive(password.encode("utf8"))
            except (UnsupportedAlgorithm,MemoryError) as exc:
                raise ValueError("SV3 derivation unavailable on this device") from exc
            return Fernet(base64.urlsafe_b64encode(key))
        if prefix.startswith(MAGIC):
            salt=prefix[len(MAGIC):]
            iterations=NEW_ITERATIONS
        elif not prefix:
            salt=legacy_salt
            iterations=LEGACY_ITERATIONS
        else:
            raise ValueError("Unsupported vault format")
        if not isinstance(salt,bytes) or len(salt)!=SALT_SIZE:
            raise ValueError("Invalid salt")
        return Fernet(self._derive_key(password,salt,iterations))

    def unlock(self, master_password: str, *, create=True, create_only=False) -> bool:
        self.lock()
        if not isinstance(master_password, str) or (create_only and not create):
            return False
        try:
            try:
                raw = _read(self.vault_file)
            except FileNotFoundError:
                # An empty vault is persisted immediately, so even an empty
                # vault authenticates the next unlock. Never replace a file
                # that appeared while deriving the key.
                if not create or not 15 <= len(master_password) <= 1024:
                    return False
                salt = os.urandom(SALT_SIZE)
                prefix = MAGIC + salt
                fernet = Fernet(self._derive_key(master_password, salt, NEW_ITERATIONS))
                data = {"passwords": {}, "created": _now()}
                raw = self._encode(fernet, prefix, data)
                with _writer_lock(self.vault_file):
                    self._atomic_write(raw, create=True)
            else:
                if create_only:
                    return False
                if raw.startswith(STANDALONE):
                    prefix = raw[:len(MAGIC) + SALT_SIZE]
                    salt = prefix[len(MAGIC):]
                    token = raw[len(prefix):]
                else:
                    # Original format stays readable/writable without migration.
                    # Never invent a replacement salt for existing ciphertext.
                    prefix = b""
                    salt = _read(self.salt_file, SALT_SIZE)
                    token = raw
                if len(salt) != SALT_SIZE:
                    raise ValueError("Invalid salt")
                fernet = self._cipher(master_password,prefix,salt if not prefix else None)
                data = _decode(fernet, token)
            # Publish authenticated state only after the whole operation succeeds.
            self._fernet = fernet
            self._data = data
            self._prefix = prefix
            self._snapshot = raw
            self._legacy_salt = salt if not prefix else None
            return True
        except (InvalidToken, OSError, ValueError, TypeError, OverflowError, RecursionError, RuntimeError, UnsupportedAlgorithm, MemoryError):
            self.lock()
            return False

    @staticmethod
    def _encode(fernet, prefix, data):
        raw = prefix + fernet.encrypt(json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8"))
        if len(raw) > MAX_BYTES:
            raise ValueError("Vault exceeds supported size")
        return raw

    def _atomic_write(self, raw, *, create=False, destination=None):
        destination = self.vault_file if destination is None else Path(destination)
        try:
            publish(destination,raw,create=create,prefix=".securevault-")
            try:
                if _read(destination)!=raw:
                    raise OSError("Readback mismatch")
            except (OSError,ValueError) as exc:
                raise PublicationUncertain("Output published; readback not confirmed. Reopen and authenticate.") from exc
        except PublicationUncertain:
            if destination==self.vault_file:
                self.lock()
            raise

    def _check_snapshot(self):
        try:
            matches = _read(self.vault_file) == self._snapshot
            if self._legacy_salt is not None:
                matches = matches and _read(self.salt_file, SALT_SIZE) == self._legacy_salt
        except (OSError, ValueError):
            matches = False
        if not matches:
            self.lock()
            raise RuntimeError("Vault or legacy salt changed on disk; unlock again")

    def change_master_password(self, current_password, new_password):
        """Reauthenticate and atomically rekey; older backups keep their old key.

        A successful legacy rotation explicitly migrates the ciphertext to SV2.
        No original salt or backup is deleted. Pre-publication failures preserve\n        state; uncertain publication locks the session.
        """
        self._require_unlocked()
        if not isinstance(current_password, str) or not isinstance(new_password, str):
            raise TypeError("Passwords must be text")
        if not 15 <= len(new_password) <= 1024 or current_password == new_password:
            raise ValueError("Choose a different new master password of 15–1024 characters")
        with _writer_lock(self.vault_file):
            self._check_snapshot()
            old = self._cipher(current_password,self._prefix,self._legacy_salt)
            try:
                authenticated = _decode(old, self._snapshot[len(self._prefix):])
            except (InvalidToken, ValueError, TypeError, UnicodeError, RecursionError):
                self.lock()
                raise PermissionError("Current master authentication failed")
            salt = os.urandom(SALT_SIZE)
            prefix = (MAGIC_V3 if self._prefix.startswith(MAGIC_V3) else MAGIC) + salt
            new = self._cipher(new_password,prefix)
            raw = self._encode(new, prefix, authenticated)
            self._atomic_write(raw)
            self._fernet = new
            self._prefix = prefix
            self._legacy_salt = None
            self._snapshot = raw
            self._data = authenticated

    def _persist(self, data):
        self._require_unlocked()
        with _writer_lock(self.vault_file):
            self._check_snapshot()
            raw = self._encode(self._fernet, self._prefix, data)
            self._atomic_write(raw)
            self._snapshot = raw
            self._data = data

    def backup(self, destination):
        """Copy authenticated standalone ciphertext without replacing any file."""
        self._require_unlocked()
        if not self._prefix.startswith(STANDALONE):
            raise ValueError("Legacy backup requires both ciphertext and original salt")
        target = Path(destination).absolute()
        with _writer_lock(self.vault_file):
            self._check_snapshot()
            self._atomic_write(self._snapshot, create=True, destination=target)
            if _read(target) != self._snapshot:
                raise OSError("Backup was written but readback verification failed")

    @classmethod
    def verify_backup(cls, source, password, destination=None):
        """Authenticate a standalone backup, optionally restore to a NEW file.

        No active session, plaintext output, legacy migration or overwrite.
        A verified snapshot may still be stale; this is not rollback detection.
        """
        source = Path(source).absolute()
        raw = _read(source)
        prefix_size = len(MAGIC) + SALT_SIZE
        if not raw.startswith(STANDALONE) or len(raw) <= prefix_size:
            raise ValueError("Expected standalone SV2 or SV3 encrypted backup")
        if not isinstance(password, str):
            raise TypeError("Password must be text")
        inspector = cls(source)
        try:
            cipher = inspector._cipher(password,raw[:prefix_size])
            try:
                data = _decode(cipher, raw[prefix_size:])
            except (InvalidToken, ValueError, TypeError, OverflowError, RecursionError) as exc:
                raise ValueError("Backup authentication or validation failed") from exc
            count = len(data["passwords"])
            if destination is not None:
                target = Path(destination).absolute()
                # No overwrite even if target appears after the dialog.
                with _writer_lock(target):
                    if _read(source) != raw:
                        raise RuntimeError("Backup changed during verification")
                    inspector._atomic_write(raw, create=True, destination=target)
                    if _read(target) != raw:
                        raise OSError("Restored copy written but readback verification failed")
            return {"entry_count": count, "restored": destination is not None}
        finally:
            inspector.lock()

    @classmethod
    def migrate_copy(cls, source, destination, current_password, new_password, *, legacy_salt_file="vault.salt"):
        """Authenticate an existing vault and publish a NEW SV3 copy only.

        No in-place migration, plaintext output or changes to the original.
        Older clients cannot read SV3; keep source and original legacy salt.
        """
        if not isinstance(new_password,str) or not 15<=len(new_password)<=1024:
            raise ValueError("Choose a new passphrase of 15–1024 characters")
        source=Path(source).absolute()
        target=Path(destination).absolute()
        if target.exists() or target.is_symlink():
            raise FileExistsError("Choose a new destination")
        inspector=cls(source,legacy_salt_file)
        try:
            if not inspector.unlock(current_password,create=False):
                raise ValueError("Source authentication failed")
            with _writer_lock(source):
                inspector._check_snapshot()
                prefix=MAGIC_V3+os.urandom(SALT_SIZE)
                cipher=inspector._cipher(new_password,prefix)
                raw=inspector._encode(cipher,prefix,inspector._data)
                # Authenticate candidate before publication and compare exact data.
                if _decode(cipher,raw[len(prefix):])!=inspector._data:
                    raise ValueError("Candidate validation failed")
                with _writer_lock(target):
                    inspector._atomic_write(raw,create=True,destination=target)
                    if _read(target)!=raw:
                        raise OSError("Migrated copy created but readback not verified")
                return {"entry_count":len(inspector._data["passwords"]),"format":"SV3"}
        finally:
            inspector.lock()

    def save(self):
        self._persist(self._data)

    def add_password(self, service: str, username: str, password: str, *, category=None):
        self._require_unlocked()
        if not all(isinstance(value, str) for value in (service, username, password)):
            raise TypeError("Credential fields must be text")
        if not service.strip() or not password:
            raise ValueError("Service and password are required")
        if category is not None and (not isinstance(category, str) or len(category) > 80):
            raise ValueError("Category must be text of at most 80 characters")
        candidate = copy.deepcopy(self._data)
        # Preserve unknown metadata and original creation date on edits.
        entry = candidate["passwords"].get(service, {}).copy()
        entry.setdefault("added", _now())
        entry.update(username=username, password=password)
        if category is not None:
            entry["category"] = category.strip()
        candidate["passwords"][service] = entry
        self._persist(candidate)

    def get_password(self, service: str):
        self._require_unlocked()
        return copy.deepcopy(self._data["passwords"].get(service))

    def list_services(self):
        self._require_unlocked()
        return list(self._data["passwords"])

    def delete_password(self, service: str) -> bool:
        self._require_unlocked()
        if service not in self._data["passwords"]:
            return False
        candidate = copy.deepcopy(self._data)
        del candidate["passwords"][service]
        self._persist(candidate)
        return True


if __name__ == "__main__":
    print("SecureVault local library. See README.md for usage.")
