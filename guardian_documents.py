"""Use a separately verified stock age executable for streaming files.

Recipient-based encryption/decryption only. No custom encryption protocol.
Use an existing private destination directory. Decryption creates plaintext
only at the explicitly requested destination, via a private temporary file.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

CHUNK = 1024 * 1024
RECIPIENT = re.compile(r"age1[0-9a-z]{20,160}\Z")


def digest(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        while chunk := f.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


def checked_binary(path, sha256):
    p = Path(path).resolve(strict=True)
    if not p.is_file() or not re.fullmatch("[0-9a-fA-F]{64}", sha256) or digest(p) != sha256.lower():
        raise ValueError("age executable does not match the expected trusted digest")
    return p


def publish_copy(source, destination):
    """Exclusive publication compatible with filesystems lacking hard links.

    A crash can leave an incomplete destination; never label it verified
    without readback. A caller must use a private directory.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    expected = digest(source)
    fd = os.open(destination, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as dst, Path(source).open("rb") as src:
            while block := src.read(CHUNK):
                dst.write(block)
            dst.flush()
            os.fsync(dst.fileno())
        if digest(destination) != expected:
            raise OSError("Destination readback differs")
    except BaseException as exc:
        raise OSError("Destination may be incomplete; inspect it before retrying. No existing file was overwritten.") from exc


def transform(binary, binary_sha256, source, destination, *, recipient=None, identity=None):
    if (recipient is None) == (identity is None):
        raise ValueError("Choose one recipient for encryption or one identity for decryption")
    src = Path(source)
    dst = Path(destination)
    if dst.exists() or dst.is_symlink() or not dst.parent.is_dir():
        raise ValueError("Destination must be absent in an existing private directory")
    exe = checked_binary(binary, binary_sha256)
    if recipient is not None:
        if not isinstance(recipient, str) or not RECIPIENT.fullmatch(recipient):
            raise ValueError("Use a standard age public recipient key")
        args = ["--encrypt", "--recipient", recipient]
    else:
        identity = Path(identity).resolve(strict=True)
        if not identity.is_file():
            raise ValueError("Select a regular age identity file")
        args = ["--decrypt", "--identity", str(identity)]
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(src, flags)
    with os.fdopen(fd, "rb") as infile:
        if not stat.S_ISREG(os.fstat(infile.fileno()).st_mode):
            raise ValueError("Only regular source files are supported")
        with tempfile.TemporaryDirectory(prefix=".guardian-age-", dir=dst.parent) as tmp:
            stage = Path(tmp)/"stage"
            with stage.open("xb") as out:
                result = subprocess.run([str(exe), *args], stdin=infile, stdout=out, check=False)
                if result.returncode:
                    raise ValueError("age operation failed; destination was not published")
                out.flush()
                os.fsync(out.fileno())
            publish_copy(stage, dst)
    return {"verified_write": True, "bytes": dst.stat().st_size}


def restore_drill(binary, sha256, archive, identity, expected_sha256, private_directory):
    if not re.fullmatch("[0-9a-fA-F]{64}", expected_sha256):
        raise ValueError("A previously trusted plaintext SHA-256 is required")
    with tempfile.TemporaryDirectory(prefix=".guardian-drill-", dir=private_directory) as tmp:
        restored = Path(tmp)/"restored"
        transform(binary, sha256, archive, restored, identity=identity)
        return {"authenticated_restore": True, "matches_expected": digest(restored) == expected_sha256.lower(),
                "limitation": "Temporary plaintext deletion is not secure erasure; use a trusted encrypted local drive."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--age", required=True)
    parser.add_argument("--age-sha256", required=True)
    parser.add_argument("source")
    parser.add_argument("destination")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--recipient")
    mode.add_argument("--identity")
    a = parser.parse_args()
    result = transform(a.age, a.age_sha256, a.source, a.destination, recipient=a.recipient, identity=a.identity)
    print("Verified write:", result["bytes"], "bytes")


if __name__ == "__main__":
    main()
