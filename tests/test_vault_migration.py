import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.fernet import Fernet
from vault import SecureVault,MAGIC,MAGIC_V3

OLD="synthetic existing vault phrase"
NEW="synthetic migrated vault phrase"


class MigrationTests(unittest.TestCase):
    def test_sv2_migrate_rekey_and_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            source,target,backup=p/"old.enc",p/"new.enc",p/"backup.enc"
            vault=SecureVault(source)
            self.assertTrue(vault.unlock(OLD))
            vault.add_password("synthetic.invalid","synthetic","test-only")
            old=source.read_bytes()
            self.assertTrue(old.startswith(MAGIC))
            self.assertEqual(SecureVault.migrate_copy(source,target,OLD,NEW),{"entry_count":1,"format":"SV3"})
            self.assertEqual(source.read_bytes(),old)
            self.assertTrue(target.read_bytes().startswith(MAGIC_V3))
            newer=SecureVault(target)
            self.assertFalse(newer.unlock(OLD,create=False))
            self.assertTrue(newer.unlock(NEW,create=False))
            self.assertEqual(newer.get_password("synthetic.invalid")["password"],"test-only")
            newer.add_password("second.invalid","synthetic","second-test")
            newer.backup(backup)
            self.assertEqual(SecureVault.verify_backup(backup,NEW)["entry_count"],2)
            restored=p/"restored.enc"
            SecureVault.verify_backup(backup,NEW,restored)
            self.assertEqual(restored.read_bytes(),backup.read_bytes())
            rotated="synthetic rotated vault phrase"
            newer.change_master_password(NEW,rotated)
            self.assertTrue(target.read_bytes().startswith(MAGIC_V3))
            self.assertTrue(SecureVault(target).unlock(rotated,create=False))
            self.assertFalse(SecureVault(target).unlock(NEW,create=False))
            self.assertTrue(SecureVault(backup).unlock(NEW,create=False))

    def test_legacy_preservation_and_failed_migration(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            source,salt,target=p/"legacy.enc",p/"legacy.salt",p/"new.enc"
            salt.write_bytes(os.urandom(16))
            v=SecureVault(source,salt)
            source.write_bytes(Fernet(v._derive_key(OLD,salt.read_bytes(),480000)).encrypt(b'{"created":"legacy","passwords":{}}'))
            before=source.read_bytes(),salt.read_bytes()
            with self.assertRaises(ValueError):
                SecureVault.migrate_copy(source,target,"wrong",NEW,legacy_salt_file=salt)
            self.assertFalse(target.exists())
            with patch("vault.os.link",side_effect=OSError("synthetic disk failure")):
                with self.assertRaises(OSError):
                    SecureVault.migrate_copy(source,target,OLD,NEW,legacy_salt_file=salt)
            self.assertFalse(target.exists())
            SecureVault.migrate_copy(source,target,OLD,NEW,legacy_salt_file=salt)
            self.assertEqual((source.read_bytes(),salt.read_bytes()),before)
            self.assertTrue(SecureVault(target,p/"missing.salt").unlock(NEW,create=False))
            with self.assertRaises(FileExistsError):
                SecureVault.migrate_copy(source,target,OLD,NEW,legacy_salt_file=salt)
            damaged=bytearray(target.read_bytes())
            damaged[-10]^=1
            target.write_bytes(damaged)
            self.assertFalse(SecureVault(target).unlock(NEW,create=False))
