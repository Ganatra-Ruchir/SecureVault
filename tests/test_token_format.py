import unittest
from cryptography.fernet import Fernet, InvalidToken
from token_format import decrypt_canonical


class TokenFormatTests(unittest.TestCase):
    def test_canonical_and_noncanonical_encodings(self):
        cipher=Fernet(Fernet.generate_key())
        for size in (0,16,32):
            token=cipher.encrypt(b"x"*size)
            self.assertEqual(decrypt_canonical(cipher,token),b"x"*size)
            for changed in (token[:-1],token+b"=",token+b"\n",b" "+token):
                with self.assertRaises(InvalidToken):
                    decrypt_canonical(cipher,changed)
        other=Fernet(Fernet.generate_key())
        with self.assertRaises(InvalidToken):
            decrypt_canonical(other,token)
