import json
import unittest
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from guardian_packs import verify_pack
from guardian_migrate import collect
from vault import SecureVault
from pathlib import Path
import tempfile


class GuardianMigrationPackTests(unittest.TestCase):
    def test_signed_pack_tampering_expiry_rollback(self):
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        data = {"schema": 1, "version": 4, "expires": "2027-01-01T00:00:00+00:00", "domains": ["example.invalid"], "sender_headers": ["ABCDEF"]}
        raw = json.dumps(data).encode()
        sign = lambda x: key.sign(b"SecureVault/Guardian/threat-pack/v1\0" + x)
        self.assertEqual(verify_pack(raw, sign(raw), public, 3, now)["version"], 4)
        for changed, sig, floor, time in (
            (raw+b" ", sign(raw), 3, now), (raw, sign(raw), 5, now),
            (raw, sign(raw), 3, datetime(2028,1,1,tzinfo=timezone.utc)),
            (b'{"schema":1,"schema":1}', sign(b'{"schema":1,"schema":1}'), 3, now)):
            with self.assertRaises(ValueError):
                verify_pack(changed, sig, public, floor, time)

    def test_read_only_legacy_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"test.enc"
            vault = SecureVault(path)
            self.assertTrue(vault.unlock("synthetic passphrase", create=True, create_only=True))
            vault.add_password("example", "synthetic-account", "synthetic-secret", category="test")
            before = path.read_bytes()
            raw, count = collect(vault)
            self.assertEqual(count,1)
            self.assertEqual(json.loads(raw)[0]["account"],"synthetic-account")
            self.assertEqual(json.loads(json.loads(raw)[0]["notes"])["category"],"test")
            self.assertEqual(path.read_bytes(),before)
            vault.lock()
            with self.assertRaises(PermissionError):
                collect(vault)
