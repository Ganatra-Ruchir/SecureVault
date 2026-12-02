"""Explicit, local terminal interface. No password arguments or network calls."""
import argparse
from collections import Counter
import getpass
import warnings
from pathlib import Path

from password_generator import PasswordGenerator
from vault import SecureVault
from durable_storage import PublicationUncertain
from backup_worker import verify_in_worker
from cryptography.exceptions import UnsupportedAlgorithm


def secret(prompt):
    # Refuse fallback to echoed input on unsupported terminals.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass(prompt)


def run(vault, read=input, hidden=secret, write=print, *, create_mode=None):
    try:
        if not vault.is_unlocked:
            master = hidden("Master password: ")
            creating = not vault.vault_file.exists() if create_mode is None else create_mode
            if creating:
                if master != hidden("Confirm new master password: "):
                    write("Passwords do not match.")
                    return 1
            success = vault.unlock(master, create=creating, create_only=creating)
            del master
            if not success:
                write("Unable to open vault. Check password, file and permissions.")
                return 1
        write("Local vault | list, add, view, generate, health, rekey, lock")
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
                elif command == "rekey":
                    if read("Change master password? Older backups retain their old password. [y/N] ").strip().lower() != "y":
                        continue
                    current = hidden("Current master password: ")
                    new = hidden("New master password: ")
                    confirm = hidden("Confirm new master password: ")
                    if new != confirm:
                        write("Passwords do not match.")
                    else:
                        vault.change_master_password(current, new)
                        write("Master password changed. Create a new encrypted backup.")
                    del current, new, confirm
                elif command == "health":
                    services = vault.list_services()
                    passwords = [vault.get_password(s)["password"] for s in services]
                    write(f"Entries: {len(services)}")
                    write(f"Shorter than 15 characters: {sum(len(p)<15 for p in passwords)}")
                    write(f"Entries sharing a password: {sum(n for n in Counter(passwords).values() if n > 1)}")
                    write("Local indicators only; not a breach or strength audit.")
                    del passwords
                else:
                    write("Commands: list, add, view, generate, health, rekey, lock")
            except PublicationUncertain:
                write("Write outcome uncertain. Reopen and authenticate the file before retrying.")
                return 1
            except (ValueError, OSError, PermissionError, RuntimeError, UnsupportedAlgorithm, MemoryError):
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
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument("--create",action="store_true",help="Create only; refuse an existing file")
    mode.add_argument("--verify-backup",action="store_true",help="Authenticate standalone SV2/SV3 backup without opening a session")
    mode.add_argument("--restore-to",type=Path,help="Authenticate backup and restore to new encrypted file only")
    mode.add_argument("--migrate-copy",type=Path,help="Authenticate and create a new Argon2id SV3 copy; preserve source")
    args = parser.parse_args()
    if args.migrate_copy is not None:
        try:
            current=secret("Existing master passphrase: ")
            new=secret("New copy passphrase: ")
            if new!=secret("Repeat new copy passphrase: "):
                print("Passphrases did not match.")
                return 1
            result=SecureVault.migrate_copy(args.vault_file,args.migrate_copy,current,new,legacy_salt_file=args.legacy_salt)
            print(f"Verified SV3 copy: {result['entry_count']} entries. Original preserved.")
            return 0
        except (OSError,ValueError,RuntimeError,TypeError,UnsupportedAlgorithm,MemoryError,EOFError,KeyboardInterrupt,getpass.GetPassWarning):
            print("Migration not verified. Keep the source; inspect any newly created copy.")
            return 1
    if args.verify_backup or args.restore_to is not None:
        try:
            result=verify_in_worker(args.vault_file,secret("Backup master password: "),args.restore_to)
            print(f"Authenticated backup: {result['entry_count']} entries. Freshness not verified.")
            if result["restored"]:
                print("Restored separate encrypted copy.")
            return 0
        except (OSError,ValueError,RuntimeError,TypeError,UnsupportedAlgorithm,MemoryError,EOFError,KeyboardInterrupt,getpass.GetPassWarning):
            print("Backup operation not verified. Check any new file before use.")
            return 1
    return run(SecureVault(args.vault_file, args.legacy_salt),create_mode=args.create)


if __name__ == "__main__":
    raise SystemExit(main())
