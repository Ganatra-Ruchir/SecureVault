import itertools
import math
import string
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from password_generator import PasswordGenerator, load_eff_wordlist


class GeneratorTests(unittest.TestCase):
    def setUp(self):
        self.gen = PasswordGenerator()

    def test_default_constraints(self):
        for _ in range(30):
            result = self.gen.generate()
            self.assertEqual(len(result), 24)
            for group in (self.gen.lowercase, self.gen.uppercase, self.gen.digits, self.gen.symbols):
                self.assertTrue(any(c in group for c in result))

    def test_exclusions(self):
        result = self.gen.generate(32, exclude_chars="O0Il")
        self.assertFalse(set(result) & set("O0Il"))

    def test_invalid_configuration(self):
        for length in (0, 11, 257, 2.5, True):
            with self.assertRaises(ValueError):
                self.gen.generate(length)
        with self.assertRaises(ValueError):
            self.gen.generate(use_lowercase=False, use_uppercase=False, use_digits=False, use_symbols=False)
        with self.assertRaises(ValueError):
            self.gen.generate(exclude_chars=string.digits)

    def test_small_wordlist_rejected(self):
        for words in (None, ["alpha"] * 7776, ["alpha", "beta"]):
            with self.assertRaises(ValueError):
                self.gen.generate_passphrase(words=words)
        with self.assertRaises(ValueError):
            self.gen.generate_passphrase(4, words=[])

    def test_complete_wordlist_and_entropy(self):
        codes = ["".join(p) for p in itertools.product("123456", repeat=5)]
        words = ["".join(chr(96+int(c)) for c in code) for code in codes]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "synthetic.txt"
            path.write_text("\n".join(f"{c} {w}" for c,w in zip(codes,words)), encoding="utf-8")
            loaded = load_eff_wordlist(path)
            self.assertEqual(len(loaded), 7776)
            with patch("password_generator.secrets.choice", side_effect=lambda pool: pool[-1]):
                self.assertEqual(self.gen.generate_passphrase(words=loaded), "-".join([words[-1]]*6))
            self.assertAlmostEqual(self.gen.passphrase_entropy(6,len(loaded)), 6*math.log2(7776))
            path.write_text("11111 alpha\n11111 beta", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_eff_wordlist(path)

    def test_strength_not_overstated(self):
        self.assertEqual(self.gen.check_strength("a"*30)["strength"], "needs review")
        self.assertEqual(self.gen.check_strength("predictable password phrase")["strength"], "length check passed")
        self.assertNotIn("strong", self.gen.check_strength("predictable password phrase")["strength"])
