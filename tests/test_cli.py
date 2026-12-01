import tempfile
import unittest
from pathlib import Path

from vault import SecureVault
from vault_cli import run


class CLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.vault = SecureVault(Path(self.temp.name)/"sample.enc")
        self.master = "synthetic long master phrase"

    def invoke(self, inputs, secrets):
        commands, hidden = iter(inputs), iter(secrets)
        output = []
        result = run(self.vault, read=lambda _: next(commands),
                     hidden=lambda _: next(hidden), write=output.append)
        return result, "\n".join(output)

    def test_create_add_health_lock(self):
        code, output = self.invoke(["add","example.invalid","sample-user","health","lock"],
                                  [self.master,self.master,"synthetic-short"])
        self.assertEqual(code,0)
        self.assertIn("Entries: 1",output)
        self.assertNotIn("synthetic-short",output)
        self.assertFalse(self.vault.is_unlocked)
        self.assertTrue(self.vault.unlock(self.master))
        self.assertEqual(self.vault.get_password("example.invalid")["password"],"synthetic-short")

    def test_reveal_requires_confirmation_and_replace_requires_confirmation(self):
        self.assertTrue(self.vault.unlock(self.master))
        self.vault.add_password("example.invalid","user","synthetic-hidden")
        self.vault.lock()
        code, output = self.invoke(["view","example.invalid","n","add","example.invalid","n","lock"],[self.master])
        self.assertEqual(code,0)
        self.assertNotIn("synthetic-hidden",output)
        self.assertTrue(self.vault.unlock(self.master))
        self.assertEqual(self.vault.get_password("example.invalid")["password"],"synthetic-hidden")

    def test_confirmation_and_wrong_password(self):
        code,_ = self.invoke([], [self.master,"different"])
        self.assertEqual(code,1)
        self.assertFalse(self.vault.vault_file.exists())
        self.assertTrue(self.vault.unlock(self.master))
        self.vault.lock()
        code,_ = self.invoke([], ["wrong"])
        self.assertEqual(code,1)
        self.assertFalse(self.vault.is_unlocked)

    def test_eof_locks(self):
        self.assertTrue(self.vault.unlock(self.master))
        def eof(_):
            raise EOFError
        self.assertEqual(run(self.vault,read=eof,write=lambda _:None),1)
        self.assertFalse(self.vault.is_unlocked)
