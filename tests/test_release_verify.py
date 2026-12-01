import hashlib
import tempfile
import unittest
from pathlib import Path
from release_verify import verify_bundle


class ReleaseVerificationTests(unittest.TestCase):
    def test_complete_manifest_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            body=b"synthetic binary"
            (p/"example.bin").write_bytes(body)
            digest=hashlib.sha256(body).hexdigest()
            (p/"SHA256SUMS.txt").write_text(digest+"  example.bin\n",encoding="utf8")
            self.assertEqual(verify_bundle(p)["verified_files"],1)
            (p/"example.bin").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                verify_bundle(p)
            (p/"example.bin").write_bytes(body)
            (p/"extra.bin").write_bytes(b"unexpected")
            with self.assertRaises(ValueError):
                verify_bundle(p)

    def test_path_and_duplicate_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            m=p/"SHA256SUMS.txt"
            for name in ("../outside","/absolute","C:/absolute","SHA256SUMS.txt"):
                m.write_text("0"*64+"  "+name+"\n")
                with self.assertRaises(ValueError):
                    verify_bundle(p)
            m.write_text(("0"*64+"  duplicate.bin\n")*2)
            with self.assertRaises(ValueError):
                verify_bundle(p)
