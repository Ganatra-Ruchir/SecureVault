"""Explicit, local terminal interface. No password arguments or network calls."""
import argparse
from collections import Counter
import getpass
import warnings
from pathlib import Path

from password_generator import PasswordGenerator
from vault import SecureVault


def secret(prompt):
    # Refuse fallback to echoed input on unsupported terminals.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass(prompt)


def run(vault, read=input, hidden=secret, write=print):
    try:
        if not vault.is_unlocked:
            master = hidden("Master password: ")
            if not vault.vault_file.exists():
                if master != hidden("Confirm new master password: "):
                    write("Passwords do not match.")
                    return 1
            success = vault.unlock(master)
            del master
            if not success:
                write("Unable to open vault. Check password, file and permissions.")
                return 1
        write("Local vault | list, add, view, generate, health, lock")
        while True:
            try:
                command = read("vault> ").strip().lower()
                if command in ("lock", "quit", "exit"):
                    return 0
                if command == "list":
                    for service in vault.list_services():
                        write(repr(service))
                elif command == "add":
                    service = read("Service: ").strip()
                    if vault.get_password(service) is not None:
                        if read("Replace existing entry? [y/N] ").strip().lower() != "y":
                            continue
                    username = read("Username: ")
                    password = hidden("Password: ")
                    vault.add_password(service, username, password)
                    del password
                    write("Entry saved.")
                elif command == "view":
                    item = vault.get_password(read("Service: ").strip())
                    if item is None:
                        write("Entry not found.")
                    else:
                        write("Username: " + repr(item["username"]))
                        if read("Reveal password in terminal scrollback? [y/N] ").strip().lower() == "y":
                            write(repr(item["password"]))
                        del item
                elif command == "generate":
                    if read("Display generated password in terminal scrollback? [y/N] ").strip().lower() == "y":
                        write(PasswordGenerator().generate())
                elif command == "health":
                    services = vault.list_services()
                    passwords = [vault.get_password(s)["password"] for s in services]
                    write(f"Entries: {len(services)}")
                    write(f"Shorter than 15 characters: {sum(len(p)<15 for p in passwords)}")
                    write(f"Entries sharing a password: {sum(n for n in Counter(passwords).values() if n > 1)}")
                    write("Local indicators only; not a breach or strength audit.")
                    del passwords
                else:
                    write("Commands: list, add, view, generate, health, lock")
            except (ValueError, OSError, PermissionError, RuntimeError):
                write("Operation failed. Vault data was not intentionally discarded.")
                if not vault.is_unlocked:
                    return 1
    except (EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        write("Session closed.")
        return 1
    finally:
        vault.lock()


def main():
    parser = argparse.ArgumentParser(description="Experimental local SecureVault")
    parser.add_argument("vault_file", type=Path, help="Encrypted file in a private local directory")
    parser.add_argument("--legacy-salt", type=Path, default=Path("vault.salt"))
    args = parser.parse_args()
    return run(SecureVault(args.vault_file, args.legacy_salt))


if __name__ == "__main__":
    raise SystemExit(main())
