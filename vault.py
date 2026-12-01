"""Local encrypted credential storage using Fernet; no networking."""
import base64
import copy
import errno
import json
import os
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"SV2\x00"
SALT_SIZE = 16
MAX_BYTES = 16 * 1024 * 1024
LEGACY_ITERATIONS = 480000
NEW_ITERATIONS = 600000


def _now():
    return datetime.now(timezone.utc).isoformat()


def _read(path, limit=MAX_BYTES):
    if path.is_symlink():
        raise OSError("Symbolic links are not supported for vault files")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Vault exceeds supported size")
    return data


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

    def _require_unlocked(self):
        if not self.is_unlocked:
            raise PermissionError("Vault is locked")

    def _derive_key(self, password, salt, iterations=LEGACY_ITERATIONS):
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations
        )
        return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))

    def unlock(self, master_password: str) -> bool:
        self.lock()
        if not isinstance(master_password, str):
            return False
        try:
            try:
                raw = _read(self.vault_file)
            except FileNotFoundError:
                # An empty vault is persisted immediately, so even an empty
                # vault authenticates the next unlock. Never replace a file
                # that appeared while deriving the key.
                if len(master_password) < 15:
                    return False
                salt = os.urandom(SALT_SIZE)
                prefix = MAGIC + salt
                fernet = Fernet(self._derive_key(master_password, salt, NEW_ITERATIONS))
                data = {"passwords": {}, "created": _now()}
                raw = self._encode(fernet, prefix, data)
                self._atomic_write(raw, create=True)
            else:
                if raw.startswith(MAGIC):
                    prefix = raw[:len(MAGIC) + SALT_SIZE]
                    salt = prefix[len(MAGIC):]
                    token = raw[len(prefix):]
                    iterations = NEW_ITERATIONS
                else:
                    # Original format stays readable/writable without migration.
                    # Never invent a replacement salt for existing ciphertext.
                    prefix = b""
                    salt = _read(self.salt_file, SALT_SIZE)
                    token = raw
                    iterations = LEGACY_ITERATIONS
                if len(salt) != SALT_SIZE:
                    raise ValueError("Invalid salt")
                fernet = Fernet(self._derive_key(master_password, salt, iterations))
                data = _validate(json.loads(fernet.decrypt(token).decode("utf-8")))
            # Publish authenticated state only after the whole operation succeeds.
            self._fernet = fernet
            self._data = data
            self._prefix = prefix
            self._snapshot = raw
            return True
        except (InvalidToken, OSError, ValueError, TypeError, OverflowError, RecursionError):
            self.lock()
            return False

    @staticmethod
    def _encode(fernet, prefix, data):
        raw = prefix + fernet.encrypt(json.dumps(data, ensure_ascii=False).encode("utf-8"))
        if len(raw) > MAX_BYTES:
            raise ValueError("Vault exceeds supported size")
        return raw

    def _atomic_write(self, raw, *, create=False, destination=None):
        destination = self.vault_file if destination is None else Path(destination)
        # Same-directory temporary file, private by default on POSIX.
        # Flush ciphertext before publishing. No plaintext temporary file.
        fd, temporary = tempfile.mkstemp(prefix=".securevault-", dir=destination.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            if create:
                # Atomic no-clobber creation on filesystems supporting hard links.
                os.link(temporary, destination)
            else:
                os.replace(temporary, destination)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass

    def _persist(self, data):
        self._require_unlocked()
        with _writer_lock(self.vault_file):
            if _read(self.vault_file) != self._snapshot:
                self.lock()
                raise RuntimeError("Vault changed on disk; unlock again before editing")
            raw = self._encode(self._fernet, self._prefix, data)
            self._atomic_write(raw)
            self._snapshot = raw
            self._data = data

    def backup(self, destination):
        """Copy authenticated standalone ciphertext without replacing any file."""
        self._require_unlocked()
        if not self._prefix.startswith(MAGIC):
            raise ValueError("Legacy backup requires both ciphertext and original salt")
        target = Path(destination).absolute()
        with _writer_lock(self.vault_file):
            if _read(self.vault_file) != self._snapshot:
                self.lock()
                raise RuntimeError("Vault changed on disk; unlock again")
            self._atomic_write(self._snapshot, create=True, destination=target)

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
