import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from backup_worker import verify_in_worker
from vault import SecureVault

PASSWORD="synthetic backup worker passphrase"


class BackupWorkerTests(unittest.TestCase):
    def test_real_spawn_verify_restore_and_wrong_password(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            source=root/"source.enc"
            v=SecureVault(source)
            self.assertTrue(v.unlock(PASSWORD))
            v.add_password("example.invalid","synthetic","test-only")
            v.lock()
            original=source.read_bytes()
            self.assertEqual(verify_in_worker(source,PASSWORD),{"entry_count":1,"restored":False})
            target=root/"restored.enc"
            self.assertEqual(verify_in_worker(source,PASSWORD,target),{"entry_count":1,"restored":True})
            self.assertEqual(target.read_bytes(),original)
            with self.assertRaises(ValueError):
                verify_in_worker(source,"incorrect synthetic phrase",root/"not-created.enc")
            self.assertFalse((root/"not-created.enc").exists())
            with self.assertRaises(ValueError):
                verify_in_worker(source,PASSWORD,target)
            self.assertEqual(source.read_bytes(),original)
            self.assertEqual(target.read_bytes(),original)

    def test_sv3_and_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            source=root/"source.enc"
            v=SecureVault(source)
            self.assertTrue(v.unlock(PASSWORD))
            v.lock()
            target=root/"sv3.enc"
            SecureVault.migrate_copy(source,target,PASSWORD,PASSWORD)
            self.assertEqual(verify_in_worker(target,PASSWORD)["entry_count"],0)
            with patch("backup_worker.TIMEOUT",0):
                with self.assertRaises(ValueError):
                    verify_in_worker(target,PASSWORD)
