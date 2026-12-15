import tempfile
import unittest
import zipfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from guardian_apk import inspect
from guardian_witness import sign_checkpoint,verify_checkpoint,exchange_decision

class GuardianRemainingTests(unittest.TestCase):
    def test_apk_static_and_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"synthetic.apk"
            with zipfile.ZipFile(path,"w") as z:
                z.writestr("AndroidManifest.xml",'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.example"><uses-permission android:name="android.permission.READ_SMS"/></manifest>')
                z.writestr("classes.dex",b"synthetic")
                z.writestr("../bad",b"synthetic")
            report=inspect(path)
            self.assertEqual(report["signature_status"],"not verified")
            self.assertEqual(report["sensitive_permissions"],["android.permission.READ_SMS"])
            self.assertIn("Suspicious archive path or symbolic link",report["findings"])
    def test_witness_replay_conflict_and_tamper(self):
        key=Ed25519PrivateKey.generate(); v="1"*32;a="a"*64;b="b"*64;c="c"*64
        signature=sign_checkpoint(key,v,2,b,a)
        def check(seq,snap,parent,actual=b):
            return verify_checkpoint(key.public_key(),signature,v,seq,snap,parent,trusted_sequence=1,trusted_snapshot=a,actual_snapshot=actual)
        self.assertEqual(check(2,b,a),"next")
        self.assertEqual(check(2,b,a,c),"snapshot_mismatch")
        with self.assertRaises(ValueError): check(2,c,a,c)
        old=sign_checkpoint(key,v,1,a,c)
        self.assertEqual(verify_checkpoint(key.public_key(),old,v,1,a,c,trusted_sequence=2,trusted_snapshot=b,actual_snapshot=a),"rollback")
        self.assertEqual(exchange_decision(b,c,a),"conflict_preserve_both")
        self.assertEqual(exchange_decision(a,b,a),"remote_changed")
    def test_permanent_mask(self):
        try: from PIL import Image
        except ImportError: self.skipTest("Pillow not installed")
        from guardian_mask import create_copy
        with tempfile.TemporaryDirectory() as tmp:
            src=Path(tmp)/"original.png";dst=Path(tmp)/"copy.png"
            Image.new("RGB",(240,100),(255,0,0)).save(src)
            original=src.read_bytes()
            create_copy(src,dst,[(0,0,30,20)],"TEST ONLY")
            with Image.open(dst) as img:
                self.assertEqual(img.getpixel((5,5)),(0,0,0))
                self.assertEqual(img.getpixel((40,40)),(255,0,0))
                self.assertEqual(img.size,(240,132))
            self.assertEqual(src.read_bytes(),original)
            with self.assertRaises(ValueError): create_copy(src,dst,[(0,0,30,20)],"TEST ONLY")
