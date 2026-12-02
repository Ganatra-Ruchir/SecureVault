import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from vault import SecureVault,MAGIC,NEW_ITERATIONS
from durable_storage import publish,PublicationUncertain
from cryptography.fernet import Fernet

PASSWORD="synthetic test vault passphrase"


class DurableStorageTests(unittest.TestCase):
    def test_prepublication_flush_failure_preserves_old_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"original"
            p.write_bytes(b"old")
            with patch("durable_storage.os.fsync",side_effect=OSError("synthetic disk failure")):
                with self.assertRaises(OSError) as caught:
                    publish(p,b"new",create=False)
            self.assertNotIsInstance(caught.exception,PublicationUncertain)
            self.assertEqual(p.read_bytes(),b"old")
            self.assertEqual(list(Path(tmp).iterdir()),[p])

    def test_postpublication_failure_requires_reauthentication(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"vault.enc"
            vault=SecureVault(p)
            self.assertTrue(vault.unlock(PASSWORD))
            with patch("durable_storage.sync_parent",side_effect=OSError("synthetic directory flush failure")):
                with self.assertRaises(PublicationUncertain):
                    vault.add_password("example.invalid","synthetic","test-only")
            self.assertFalse(vault.is_unlocked)
            self.assertTrue(vault.unlock(PASSWORD,create=False))
            self.assertEqual(vault.list_services(),["example.invalid"])

    def test_postpublication_rotation_failure_locks(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"vault.enc"
            vault=SecureVault(p)
            self.assertTrue(vault.unlock(PASSWORD))
            new="synthetic rotated passphrase"
            with patch("durable_storage.sync_parent",side_effect=OSError("synthetic failure")):
                with self.assertRaises(PublicationUncertain):
                    vault.change_master_password(PASSWORD,new)
            self.assertFalse(vault.is_unlocked)
            self.assertTrue(vault.unlock(new,create=False))

    def test_no_clobber_and_new_output_uncertain(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"copy"
            with patch("durable_storage.sync_parent",side_effect=OSError("synthetic failure")):
                with self.assertRaises(PublicationUncertain):
                    publish(p,b"new")
            self.assertEqual(p.read_bytes(),b"new")
            with self.assertRaises(FileExistsError):
                publish(p,b"other")
            self.assertEqual(p.read_bytes(),b"new")
            self.assertEqual(list(Path(tmp).iterdir()),[p])

    def test_authenticated_nonfinite_metadata_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"vault.enc"
            v=SecureVault(p)
            salt=os.urandom(16)
            cipher=Fernet(v._derive_key(PASSWORD,salt,NEW_ITERATIONS))
            raw=MAGIC+salt+cipher.encrypt(b'{"created":"test","passwords":{},"metadata":1e999}')
            p.write_bytes(raw)
            self.assertFalse(v.unlock(PASSWORD,create=False))
            self.assertEqual(p.read_bytes(),raw)
