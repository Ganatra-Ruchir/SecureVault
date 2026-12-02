import os
import shutil
import tempfile
import unittest
from pathlib import Path
from ready_checks import RestoreDrill,lock_policy


class ReadyChecksTests(unittest.TestCase):
    def test_restore_drill_real_copy_mismatch_and_alias(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"original.txt"
            q=Path(tmp)/"restored.txt"
            a=Path(tmp)/"alias.txt"
            drill=RestoreDrill()
            with self.assertRaises(ValueError):
                drill.verify(p)
            drill.create(p)
            original=p.read_bytes()
            self.assertEqual(drill.verify(p),"original_or_alias")
            os.link(p,a)
            self.assertEqual(drill.verify(a),"original_or_alias")
            shutil.copyfile(p,q)
            self.assertEqual(drill.verify(q),"match")
            q.write_bytes(b"wrong")
            self.assertEqual(drill.verify(q),"different")
            with self.assertRaises(FileExistsError):
                drill.create(p)
            self.assertEqual(p.read_bytes(),original)
            q.write_bytes(original)
            p.unlink()
            self.assertEqual(drill.verify(q),"match")

    def test_policy_distinguishes_unknown_and_configured(self):
        self.assertEqual(lock_policy("linux",lambda:60)["status"],"unsupported")
        self.assertEqual(lock_policy("win32",lambda:60),{"status":"configured","seconds":60})
        self.assertEqual(lock_policy("win32",lambda:0)["status"],"not_enabled_by_policy")
        for val in (True,-1,"60",600000):
            self.assertEqual(lock_policy("win32",lambda:val)["status"],"unknown")
        def missing():
            raise FileNotFoundError
        self.assertEqual(lock_policy("win32",missing)["status"],"unknown")

    @unittest.skipUnless(os.name=="nt","actual Windows policy reader")
    def test_windows_read_only_smoke(self):
        self.assertIn(lock_policy()["status"],("configured","unknown","not_enabled_by_policy"))
