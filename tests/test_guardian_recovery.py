import unittest
from guardian_recovery import create_recovery,restore_recovery
try:
    import shamir_mnemonic
except ImportError:
    shamir_mnemonic=None

@unittest.skipIf(shamir_mnemonic is None,"optional SLIP-39 reference library not installed")
class RecoveryTests(unittest.TestCase):
    def test_two_of_three_and_authentication(self):
        from itertools import combinations
        archive,shares=create_recovery(b"synthetic backup")
        self.assertEqual(len(shares),3)
        for pair in combinations(shares,2):
            self.assertEqual(restore_recovery(archive,pair),b"synthetic backup")
        for invalid in ((shares[0],),(shares[0],shares[0])):
            with self.assertRaises(ValueError):restore_recovery(archive,invalid)
        with self.assertRaises(ValueError):restore_recovery(archive[:-1]+bytes([archive[-1]^1]),shares[:2])
