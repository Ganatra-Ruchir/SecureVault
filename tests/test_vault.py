import base64
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from vault import SecureVault, _writer_lock


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        old = os.getcwd()
        os.chdir(self.temp.name)
        self.addCleanup(os.chdir, old)
        self.path = Path("test.enc")
        self.vault = SecureVault(self.path)
        self.password = "synthetic master password for tests"

    def populate(self):
        self.assertTrue(self.vault.unlock(self.password))
        self.vault.add_password("example.invalid", "synthetic-user", "synthetic-secret")

    def test_wrong_password_revokes_session(self):
        self.populate()
        before = self.path.read_bytes()
        self.assertFalse(self.vault.unlock("wrong password"))
        with self.assertRaises(PermissionError):
            self.vault.get_password("example.invalid")
        with self.assertRaises(PermissionError):
            self.vault.add_password("other", "user", "secret")
        with self.assertRaises(PermissionError):
            self.vault.save()
        self.assertEqual(self.path.read_bytes(), before)

    def test_new_empty_vault_is_persisted_and_authenticated(self):
        self.assertTrue(self.vault.unlock(self.password))
        self.assertTrue(self.path.is_file())
        self.assertFalse(SecureVault(self.path).unlock("wrong password"))

    def test_independent_portable_vaults(self):
        self.populate()
        other = SecureVault("other.enc")
        self.assertTrue(other.unlock(self.password))
        self.assertNotEqual(self.path.read_bytes()[:20], Path("other.enc").read_bytes()[:20])
        Path("copy.enc").write_bytes(self.path.read_bytes())
        self.assertFalse(Path("vault.salt").exists())
        copy = SecureVault("copy.enc")
        self.assertTrue(copy.unlock(self.password))
        self.assertEqual(copy.get_password("example.invalid")["password"], "synthetic-secret")

    def test_lock_and_detached_record(self):
        self.populate()
        item = self.vault.get_password("example.invalid")
        item["password"] = "modified"
        self.assertEqual(self.vault.get_password("example.invalid")["password"], "synthetic-secret")
        self.vault.lock()
        with self.assertRaises(PermissionError):
            self.vault.list_services()

    def test_failed_write_preserves_disk_and_memory(self):
        self.populate()
        before = self.path.read_bytes()
        with patch("vault.os.replace", side_effect=OSError("synthetic write failure")):
            with self.assertRaises(OSError):
                self.vault.add_password("new", "user", "secret")
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.vault.list_services(), ["example.invalid"])
        self.assertEqual(set(Path(".").iterdir()), {self.path, Path("test.enc.lock")})

    def test_tampering_rejected_without_rewrite(self):
        self.populate()
        data = bytearray(self.path.read_bytes())
        data[-10] ^= 1
        self.path.write_bytes(data)
        self.assertFalse(self.vault.unlock(self.password))
        self.assertEqual(self.path.read_bytes(), data)

    def test_legacy_format_preserved(self):
        salt = os.urandom(16)
        Path("vault.salt").write_bytes(salt)
        key = base64.urlsafe_b64encode(PBKDF2HMAC(
            algorithm=hashes.SHA256(), length=32, salt=salt, iterations=480000
        ).derive(self.password.encode()))
        self.path.write_bytes(Fernet(key).encrypt(json.dumps({
            "created": "legacy", "passwords": {
                "old": {"username": "synthetic", "password": "test", "added": "legacy"}
            }
        }).encode()))
        self.assertTrue(self.vault.unlock(self.password))
        self.assertEqual(self.vault.get_password("old")["password"], "test")
        self.vault.add_password("new", "user", "test")
        self.assertIn("old", json.loads(Fernet(key).decrypt(self.path.read_bytes()))["passwords"])
        self.assertEqual(Path("vault.salt").read_bytes(), salt)

    def test_missing_legacy_salt_does_not_create_or_overwrite(self):
        self.path.write_bytes(b"legacy damaged ciphertext")
        self.assertFalse(self.vault.unlock(self.password))
        self.assertFalse(Path("vault.salt").exists())
        self.assertEqual(self.path.read_bytes(), b"legacy damaged ciphertext")

    def test_category_persists_and_cli_edits_preserve_metadata(self):
        self.populate()
        self.vault.add_password("example.invalid", "demo", "synthetic", category="Personal")
        added = self.vault.get_password("example.invalid")["added"]
        self.vault.add_password("example.invalid", "changed", "synthetic-new")
        self.vault.lock()
        self.assertTrue(self.vault.unlock(self.password))
        self.assertEqual(self.vault.get_password("example.invalid")["category"], "Personal")
        self.assertEqual(self.vault.get_password("example.invalid")["added"], added)
        with self.assertRaises(ValueError):
            self.vault.add_password("invalid", "demo", "synthetic", category="x"*81)

    def test_backup_is_exact_encrypted_copy_and_never_overwrites(self):
        self.populate()
        backup = Path("backup.enc")
        self.vault.backup(backup)
        self.assertEqual(backup.read_bytes(), self.path.read_bytes())
        restored = SecureVault(backup)
        self.assertTrue(restored.unlock(self.password))
        self.assertEqual(restored.get_password("example.invalid")["password"], "synthetic-secret")
        with self.assertRaises(FileExistsError):
            self.vault.backup(backup)
        with self.assertRaises(FileExistsError):
            self.vault.backup(self.path)
        self.vault.lock()
        with self.assertRaises(PermissionError):
            self.vault.backup("locked.enc")
        self.assertFalse(Path("locked.enc").exists())

    def test_other_process_lock_blocks_write(self):
        import subprocess
        import sys
        self.populate()
        before = self.path.read_bytes()
        module_dir = str(Path(__file__).resolve().parents[1])
        script = ("import sys; sys.path.insert(0,sys.argv[1]); "
                  "from pathlib import Path; from vault import _writer_lock\n"
                  "try:\n"
                  " with _writer_lock(Path(sys.argv[2])): pass\n"
                  "except RuntimeError: sys.exit(23)\n"
                  "sys.exit(1)")
        with _writer_lock(self.path.absolute()):
            child = subprocess.run([sys.executable, "-c", script, module_dir,
                                    str(self.path.absolute())], capture_output=True,
                                   text=True, timeout=10)
            self.assertEqual(child.returncode, 23, child.stderr)
            self.assertEqual(self.path.read_bytes(), before)
        self.vault.add_password("after", "user", "synthetic")
        self.assertIn("after", self.vault.list_services())

    def test_stale_session_cannot_overwrite_newer_file(self):
        self.populate()
        second = SecureVault(self.path)
        self.assertTrue(second.unlock(self.password))
        second.add_password("second", "user", "test")
        before = self.path.read_bytes()
        with self.assertRaises(RuntimeError):
            self.vault.add_password("stale", "user", "test")
        self.assertEqual(self.path.read_bytes(), before)

    def test_rotation_reauth_backup_and_stale_session(self):
        self.populate()
        backup = Path("before.enc")
        self.vault.backup(backup)
        old_prefix = self.path.read_bytes()[:20]
        stale = SecureVault(self.path)
        self.assertTrue(stale.unlock(self.password, create=False))
        new = "different synthetic master phrase"
        self.vault.change_master_password(self.password, new)
        self.assertNotEqual(self.path.read_bytes()[:20], old_prefix)
        self.assertTrue(self.vault.is_unlocked)
        self.assertEqual(self.vault.get_password("example.invalid")["password"], "synthetic-secret")
        with self.assertRaises(RuntimeError):
            stale.add_password("stale", "demo", "synthetic")
        self.assertFalse(stale.is_unlocked)
        self.assertFalse(SecureVault(self.path).unlock(self.password, create=False))
        self.assertTrue(SecureVault(self.path).unlock(new, create=False))
        self.assertTrue(SecureVault(backup).unlock(self.password, create=False))
        self.assertFalse(SecureVault(backup).unlock(new, create=False))

    def test_rotation_wrong_password_and_write_failure(self):
        self.populate()
        before = self.path.read_bytes()
        new = "different synthetic master phrase"
        with self.assertRaises(PermissionError):
            self.vault.change_master_password("incorrect", new)
        self.assertFalse(self.vault.is_unlocked)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertTrue(self.vault.unlock(self.password, create=False))
        with patch("vault.os.replace", side_effect=OSError("synthetic failure")):
            with self.assertRaises(OSError):
                self.vault.change_master_password(self.password, new)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertTrue(self.vault.is_unlocked)
        self.assertTrue(SecureVault(self.path).unlock(self.password, create=False))
        self.assertFalse(SecureVault(self.path).unlock(new, create=False))

    def test_open_only_missing_and_nonregular(self):
        self.assertFalse(self.vault.unlock(self.password, create=False))
        self.assertFalse(self.path.exists())
        self.path.mkdir()
        self.assertFalse(self.vault.unlock(self.password))
        self.assertTrue(self.path.is_dir())

    @unittest.skipUnless(hasattr(os,"mkfifo"),"POSIX FIFO")
    def test_fifo_refused_without_blocking(self):
        os.mkfifo(self.path)
        self.assertFalse(self.vault.unlock(self.password))

    def test_authenticated_duplicate_json_rejected(self):
        from vault import MAGIC, NEW_ITERATIONS
        salt=os.urandom(16)
        cipher=Fernet(self.vault._derive_key(self.password,salt,NEW_ITERATIONS))
        raw=MAGIC+salt+cipher.encrypt(b'{"created":"one","created":"two","passwords":{}}')
        self.path.write_bytes(raw)
        self.assertFalse(self.vault.unlock(self.password,create=False))
        self.assertEqual(self.path.read_bytes(),raw)

    def test_legacy_salt_change_and_explicit_migration(self):
        salt=os.urandom(16)
        salt_path=Path("vault.salt")
        salt_path.write_bytes(salt)
        cipher=Fernet(self.vault._derive_key(self.password,salt,480000))
        self.path.write_bytes(cipher.encrypt(b'{"created":"legacy","passwords":{}}'))
        self.assertTrue(self.vault.unlock(self.password,create=False))
        before=self.path.read_bytes()
        salt_path.write_bytes(os.urandom(16))
        with self.assertRaises(RuntimeError):
            self.vault.add_password("example.invalid","demo","synthetic")
        self.assertEqual(self.path.read_bytes(),before)
        salt_path.write_bytes(salt)
        self.assertTrue(self.vault.unlock(self.password,create=False))
        new="different synthetic master phrase"
        self.vault.change_master_password(self.password,new)
        self.assertTrue(self.path.read_bytes().startswith(b"SV2\x00"))
        self.assertEqual(salt_path.read_bytes(),salt)
        self.assertTrue(SecureVault(self.path,"missing.salt").unlock(new,create=False))

    def test_creation_lock_contention_leaves_no_ciphertext(self):
        with _writer_lock(self.path.absolute()):
            self.assertFalse(self.vault.unlock(self.password))
        self.assertFalse(self.path.exists())
        self.assertFalse(self.vault.is_unlocked)
        self.assertTrue(self.vault.unlock(self.password))

    def test_deleted_vault_does_not_reappear_on_mutation(self):
        self.populate()
        self.path.unlink()
        with self.assertRaises(RuntimeError):
            self.vault.add_password("new", "synthetic", "synthetic")
        self.assertFalse(self.vault.is_unlocked)
        self.assertFalse(self.path.exists())

    def test_verify_and_restore_backup_never_overwrites(self):
        self.populate()
        backup=Path("backup.enc")
        self.vault.backup(backup)
        before=self.path.read_bytes()
        self.assertEqual(SecureVault.verify_backup(backup,self.password),
                         {"entry_count":1,"restored":False})
        target=Path("restored.enc")
        self.assertEqual(SecureVault.verify_backup(backup,self.password,target),
                         {"entry_count":1,"restored":True})
        self.assertEqual(target.read_bytes(),backup.read_bytes())
        restored=SecureVault(target)
        self.assertTrue(restored.unlock(self.password,create=False))
        self.assertEqual(restored.get_password("example.invalid")["password"],"synthetic-secret")
        with self.assertRaises(FileExistsError):
            SecureVault.verify_backup(backup,self.password,self.path)
        with self.assertRaises(FileExistsError):
            SecureVault.verify_backup(backup,self.password,target)
        self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual(target.read_bytes(),before)

    def test_backup_verification_wrong_password_corruption_missing_file(self):
        self.populate()
        before=self.path.read_bytes()
        target=Path("must-not-exist.enc")
        with self.assertRaises(ValueError):
            SecureVault.verify_backup(self.path,"wrong",target)
        self.assertFalse(target.exists())
        bad=Path("bad.enc")
        raw=bytearray(before)
        raw[-10]^=1
        bad.write_bytes(raw)
        with self.assertRaises(ValueError):
            SecureVault.verify_backup(bad,self.password,target)
        with self.assertRaises(FileNotFoundError):
            SecureVault.verify_backup(Path("missing.enc"),self.password,target)
        self.assertFalse(target.exists())
        self.assertEqual(self.path.read_bytes(),before)

    def test_create_only_refuses_existing_ciphertext(self):
        self.populate()
        before=self.path.read_bytes()
        other=SecureVault(self.path)
        self.assertFalse(other.unlock(self.password,create_only=True))
        self.assertFalse(other.is_unlocked)
        self.assertEqual(self.path.read_bytes(),before)

    def test_restore_link_failure_preserves_source(self):
        self.populate()
        before=self.path.read_bytes()
        with patch("vault.os.link",side_effect=OSError("synthetic failure")):
            with self.assertRaises(OSError):
                SecureVault.verify_backup(self.path,self.password,"restore.enc")
        self.assertFalse(Path("restore.enc").exists())
        self.assertEqual(self.path.read_bytes(),before)
        self.assertFalse(any(Path(".").glob(".securevault-*")))


if __name__ == "__main__":
    unittest.main()
