"""Read-only credential migration to an explicitly selected native Guardian binary.

No plaintext export file. The original vault is never written by this script.
A trusted child receives credentials via a private inherited pipe. Python
memory is not securely erasable. Use synthetic data until externally reviewed.
"""
import argparse
import getpass
import json
from pathlib import Path
import subprocess
from vault import SecureVault

MAX_BYTES = 16 * 1024 * 1024


def collect(vault):
    if not vault.is_unlocked:
        raise PermissionError("Legacy vault is locked")
    items = []
    for service in vault.list_services():
        if len(items) >= 10000:
            raise ValueError("Too many credentials for this preview")
        entry = vault.get_password(service)
        metadata = {k: v for k, v in entry.items() if k not in ("username", "password")}
        notes = json.dumps(metadata, ensure_ascii=False, allow_nan=False, sort_keys=True)
        if len(notes.encode("utf8")) > 16384:
            raise ValueError("Legacy metadata exceeds native limit; no records imported")
        items.append({"label": service, "account": entry["username"], "password": entry["password"],
                      "website": None, "notes": notes})
    encoded = json.dumps(items, ensure_ascii=False, allow_nan=False).encode("utf8")
    if len(encoded) > MAX_BYTES:
        raise ValueError("Import exceeds native preview limit")
    return encoded, len(items)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    p.add_argument("destination", type=Path)
    p.add_argument("--native-binary", type=Path, required=True)
    p.add_argument("--legacy-salt", type=Path, default=Path("vault.salt"))
    a = p.parse_args()
    if not a.source.is_file() or a.destination.exists() or a.destination.is_symlink():
        p.error("Use an existing source and an absent destination")
    executable = a.native_binary.resolve(strict=True)
    if not executable.is_file():
        p.error("Select the trusted native Guardian binary you built and verified")
    if input("Use the selected trusted executable and create a separate encrypted copy? Type MIGRATE: ") != "MIGRATE":
        return 1
    vault = SecureVault(a.source, a.legacy_salt)
    try:
        if not vault.unlock(getpass.getpass("Legacy master passphrase: "), create=False):
            print("Source authentication failed. No output created.")
            return 1
        payload, count = collect(vault)
    finally:
        vault.lock()
    try:
        # Native child prompts for a new passphrase using its controlling terminal.
        result = subprocess.run([str(executable), "import-new", str(a.destination.absolute())],
                                input=payload, check=False)
    finally:
        del payload
    if result.returncode:
        print("Native import failed or was cancelled. Keep the original.")
        return 1
    print(f"Imported {count} credentials. Independently verify the new copy before relying on it.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
