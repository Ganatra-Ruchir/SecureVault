import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from document_safe import protect,verify,recover,MAX_DOCUMENT


class DocumentSafeTests(unittest.TestCase):
    def test_roundtrip_and_no_clobber(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            original=p/"private.txt"
            original.write_bytes(b"synthetic private document\x00\xff")
            data=original.read_bytes()
            envelope=p/"copy.svxd"
            target=p/"restored.txt"
            password="synthetic document passphrase"
            self.assertEqual(protect(original,envelope,password)["size"],len(data))
            self.assertEqual(original.read_bytes(),data)
            self.assertNotIn(data,envelope.read_bytes())
            self.assertNotIn(b"private.txt",envelope.read_bytes())
            self.assertEqual(verify(envelope,password)["status"],"authenticated")
            self.assertEqual(recover(envelope,target,password)["status"],"recovered_copy")
            self.assertEqual(target.read_bytes(),data)
            before=envelope.read_bytes()
            for src,dest in ((original,original),(original,envelope)):
                with self.assertRaises(FileExistsError):
                    protect(src,dest,password)
            with self.assertRaises(FileExistsError):
                recover(envelope,target,password)
            self.assertEqual(envelope.read_bytes(),before)

    def test_authentication_failure_no_plaintext_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            a,b,c=p/"sample",p/"sealed",p/"recover"
            a.write_bytes(b"synthetic")
            password="synthetic document passphrase"
            protect(a,b,password)
            with self.assertRaises(ValueError):
                recover(b,c,"synthetic wrong passphrase")
            self.assertFalse(c.exists())
            raw=b.read_bytes()
            b.write_bytes(raw[:-1])
            with self.assertRaises(ValueError):
                recover(b,c,password)
            self.assertFalse(c.exists())
            self.assertEqual(a.read_bytes(),b"synthetic")

    def test_limit_and_publication_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            a,b=p/"sample",p/"sealed"
            with a.open("wb") as f:
                f.truncate(MAX_DOCUMENT+1)
            password="synthetic document passphrase"
            with self.assertRaises(ValueError):
                protect(a,b,password)
            self.assertFalse(b.exists())
            a.write_bytes(b"test")
            with patch("case_intelligence.os.link",side_effect=OSError("synthetic failure")):
                with self.assertRaises(OSError):
                    protect(a,b,password)
            self.assertFalse(b.exists())
            self.assertEqual(a.read_bytes(),b"test")
            self.assertFalse(list(p.glob(".svx-*")))

    def test_empty_and_independent_salts(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            a,b,c=p/"empty",p/"sealed1",p/"sealed2"
            a.touch()
            password="synthetic document passphrase"
            protect(a,b,password)
            protect(a,c,password)
            self.assertNotEqual(b.read_bytes(),c.read_bytes())
            self.assertEqual(verify(b,password)["size"],0)
