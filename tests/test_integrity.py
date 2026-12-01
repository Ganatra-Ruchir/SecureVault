import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from integrity import fingerprint,baseline,review,save_baseline,open_baseline,export_review,MAX_FILE


class IntegrityTests(unittest.TestCase):
    def test_actual_document_change_workflow(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            a,b,c,d=[root/f"{i}.txt" for i in range(4)]
            for i,p in enumerate((a,b,c,d)):
                p.write_text(f"approved synthetic policy {i}")
            initial=baseline({k:fingerprint(p) for k,p in (("a",a),("b",b),("c",c))})
            self.assertEqual(initial["records"]["a"]["sha256"],hashlib.sha256(a.read_bytes()).hexdigest())
            b.write_text("revised synthetic policy")
            current={"a":fingerprint(a),"b":fingerprint(b),"d":fingerprint(d)}
            result=review(initial,current)
            self.assertEqual(result["counts"],{"match":1,"changed":1,"not_checked":1,"unlisted":1})
            self.assertFalse(result["complete_match"])
            self.assertTrue(review(initial,initial["records"])["complete_match"])
            path=root/"review.json"
            export_review(path,initial,current)
            report=json.loads(path.read_text())
            self.assertNotIn("rows",report)
            self.assertNotIn(str(root),path.read_text())
            self.assertNotIn(initial["records"]["a"]["sha256"],path.read_text())
            with self.assertRaises(FileExistsError):
                export_review(path,initial,current)

    def test_encrypted_baseline_wrong_passphrase_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"baseline.svxi"
            value=baseline({"private-label":{"sha256":"1"*64,"size":10}})
            password="synthetic integrity passphrase"
            save_baseline(path,value,password)
            raw=path.read_bytes()
            self.assertNotIn(b"private-label",raw)
            self.assertEqual(open_baseline(path,password),value)
            with self.assertRaises(ValueError):
                open_baseline(path,"synthetic wrong passphrase")
            with self.assertRaises(FileExistsError):
                save_baseline(path,value,password)
            path.write_bytes(raw[:-1])
            with self.assertRaises(ValueError):
                open_baseline(path,password)

    def test_regular_file_bound_and_no_content_return(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"sample.txt"
            p.write_bytes(b"synthetic private document")
            self.assertEqual(set(fingerprint(p)),{"sha256","size"})
            with self.assertRaises((OSError,ValueError)):
                fingerprint(Path(tmp))
            with p.open("wb") as f:
                f.truncate(MAX_FILE+1)
            with self.assertRaises(ValueError):
                fingerprint(p)

    def test_invalid_baseline_and_record(self):
        with self.assertRaises(ValueError):
            baseline({})
        with self.assertRaises(ValueError):
            baseline({"a":{"sha256":"1"*64,"size":True}})
        value=baseline({"a":{"sha256":"1"*64,"size":10}})
        value["records"]["a"]["size"]=11
        with self.assertRaises(ValueError):
            review(value,{})
