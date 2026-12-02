import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from guardian_documents import digest, publish_copy, transform, restore_drill
from guardian_evidence import evidence_manifest, verify_manifest


class DocumentsEvidenceTests(unittest.TestCase):
    def test_no_clobber_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            source=p/"private-original-name.txt"
            target=p/"copy"
            source.write_bytes(b"synthetic evidence")
            publish_copy(source,target)
            self.assertEqual(digest(source),digest(target))
            with self.assertRaises(FileExistsError):
                publish_copy(source,target)
            manifest=evidence_manifest([source])
            self.assertNotIn(source.name,str(manifest))
            self.assertTrue(verify_manifest([target],manifest))
            target.write_bytes(b"changed")
            self.assertFalse(verify_manifest([target],manifest))

    @unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"),"requires installed stock age")
    def test_stock_age_interop_and_restore_drill(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            exe=Path(shutil.which("age"))
            key=p/"identity.txt"
            subprocess.run([shutil.which("age-keygen"),"-o",str(key)],check=True,capture_output=True)
            recipient=subprocess.check_output([shutil.which("age-keygen"),"-y",str(key)],text=True).strip()
            source=p/"synthetic"
            source.write_bytes(b"synthetic data"*100000)
            archive=p/"file.age"
            sha=digest(exe)
            transform(exe,sha,source,archive,recipient=recipient)
            self.assertNotEqual(digest(source),digest(archive))
            self.assertTrue(restore_drill(exe,sha,archive,key,digest(source),p)["matches_expected"])
            restored=p/"restored"
            transform(exe,sha,archive,restored,identity=key)
            self.assertEqual(digest(source),digest(restored))
            with self.assertRaises(ValueError):
                transform(exe,"0"*64,source,p/"bad",recipient=recipient)
