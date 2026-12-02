import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from emergency_kit import create_kit,inspect_kit,recover_kit,rekey_kit,PartialRecovery,MAX_ITEM,MAX_ITEMS,_validate
from case_intelligence import canonical_bytes,write_new

PASSWORD="synthetic emergency kit passphrase"


class KitTests(unittest.TestCase):
    def test_full_collection_roundtrip_and_rotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            files=[]
            for i in range(MAX_ITEMS):
                path=root/f"sample-{i}.txt"
                path.write_bytes(f"synthetic document {i}".encode())
                files.append(path)
            kit=root/"personal.svxk"
            self.assertEqual(create_kit(files,kit,PASSWORD)["count"],MAX_ITEMS)
            self.assertNotIn(b"synthetic document",kit.read_bytes())
            self.assertNotIn(b"sample-0.txt",kit.read_bytes())
            rows=inspect_kit(kit,PASSWORD)
            result=recover_kit(kit,root,PASSWORD)
            self.assertEqual(result["verified"],MAX_ITEMS)
            for p,row in zip(files,rows):
                self.assertEqual((result["folder"]/row["name"]).read_bytes(),p.read_bytes())
            new=root/"new.svxk"
            newpass="synthetic new emergency passphrase"
            rekey_kit(kit,new,PASSWORD,newpass)
            self.assertEqual(inspect_kit(new,newpass),rows)
            self.assertEqual(inspect_kit(kit,PASSWORD),rows)
            with self.assertRaises(ValueError):
                inspect_kit(new,PASSWORD)
            with self.assertRaises(FileExistsError):
                create_kit(files,kit,PASSWORD)

    def test_wrong_password_and_damaged_archive_create_no_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            p=root/"one.txt"
            p.write_text("synthetic")
            kit=root/"kit.svxk"
            create_kit([p],kit,PASSWORD)
            with self.assertRaises(ValueError):
                recover_kit(kit,root,"incorrect synthetic passphrase")
            kit.write_bytes(kit.read_bytes()[:-1])
            with self.assertRaises(ValueError):
                recover_kit(kit,root,PASSWORD)
            self.assertFalse(list(root.glob("SecureVault-recovered-*")))

    def test_partial_recovery_is_explicit_and_original_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            p,q=root/"one.txt",root/"two.txt"
            p.write_bytes(b"one")
            q.write_bytes(b"two")
            kit=root/"kit.svxk"
            create_kit([p,q],kit,PASSWORD)
            raw=kit.read_bytes()
            calls=[]
            def fail_second(dest,data):
                calls.append(dest)
                if len(calls)==2:
                    raise OSError("synthetic disk failure")
                write_new(dest,data)
            with patch("emergency_kit.write_new",side_effect=fail_second):
                with self.assertRaises(PartialRecovery) as err:
                    recover_kit(kit,root,PASSWORD)
            self.assertEqual(err.exception.verified,1)
            self.assertEqual(err.exception.total,2)
            self.assertEqual(kit.read_bytes(),raw)
            self.assertEqual(len(list(err.exception.folder.iterdir())),1)

    def test_bounds_duplicate_and_invalid_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            p=root/"file.txt"
            p.write_bytes(b"x")
            kit=root/"kit.svxk"
            with self.assertRaises(ValueError):
                create_kit([p,p],kit,PASSWORD)
            with self.assertRaises(ValueError):
                create_kit([p]*(MAX_ITEMS+1),kit,PASSWORD)
            with p.open("wb") as f:
                f.truncate(MAX_ITEM+1)
            with self.assertRaises(ValueError):
                create_kit([p],kit,PASSWORD)
            self.assertFalse(kit.exists())
        for name in ("../bad.txt","01-../bad.txt","01-evil\\bad","01-file."):
            h=canonical_bytes({"schema":"svx-kit-v1","items":[{"name":name,"size":0,"sha256":"0"*64}]})
            with self.assertRaises(ValueError):
                _validate(struct.pack(">I",len(h))+h)
