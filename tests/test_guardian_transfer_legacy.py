import tempfile
import unittest
import sqlite3
from pathlib import Path
from guardian_transfer import snapshot
from guardian_legacy import authenticate
import document_safe

class TransferLegacyTests(unittest.TestCase):
    def test_snapshot_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);src=p/"vault.sqlite";dst=p/"copy.sqlite"
            with sqlite3.connect(src) as c:
                c.execute("CREATE TABLE guardian_header_v1(singleton INTEGER,vault_id BLOB)")
                c.execute("CREATE TABLE guardian_records_v1(ciphertext BLOB)")
                c.execute("INSERT INTO guardian_header_v1 VALUES(1,?)",(b"a"*16,))
                c.execute("INSERT INTO guardian_records_v1 VALUES(?)",(b"synthetic ciphertext",))
            self.assertEqual(snapshot(src,dst)["vault_id"],(b"a"*16).hex())
            with sqlite3.connect(dst) as c:
                self.assertEqual(c.execute("SELECT ciphertext FROM guardian_records_v1").fetchone()[0],b"synthetic ciphertext")
            with self.assertRaises(ValueError):snapshot(src,dst)
    def test_document_authentication_preserves_original(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);source=p/"test.txt";archive=p/"test.svx";source.write_bytes(b"synthetic")
            document_safe.protect(source,archive,"synthetic passphrase")
            original=archive.read_bytes()
            self.assertEqual(authenticate(archive,"synthetic passphrase")["format"],"document")
            with self.assertRaises(ValueError):authenticate(archive,"wrong passphrase")
            self.assertEqual(archive.read_bytes(),original)
