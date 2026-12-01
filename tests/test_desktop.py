import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vault import SecureVault

@unittest.skipUnless(os.environ.get("SECUREVAULT_GUI_TEST") == "1", "requires graphical test runner")
class DesktopTests(unittest.TestCase):
    def test_create_save_search_reveal_lock_and_reopen(self):
        import tkinter as tk
        from desktop import Desktop
        with tempfile.TemporaryDirectory() as tmp:
            root = tk.Tk()
            vault = SecureVault(Path(tmp)/"demo.enc")
            now = [100.0]
            app = Desktop(root, vault, clock=lambda: now[0], idle_seconds=5)
            try:
                root.update()
                app.master.set("synthetic long master password")
                app.confirm.set("mismatch")
                app.unlock()
                self.assertFalse(vault.is_unlocked)
                app.master.set("synthetic long master password")
                app.confirm.set("synthetic long master password")
                app.unlock()
                self.assertTrue(vault.is_unlocked)
                app.service.set("example.invalid")
                app.username.set("demo")
                app.generate()
                self.assertEqual(len(app.password.get()),24)
                secret = app.password.get()
                app.save()
                self.assertEqual(app.password.get(),"")
                self.assertEqual(vault.get_password("example.invalid")["password"],secret)
                backup = Path(tmp)/"backup.enc"
                with patch("desktop.filedialog.asksaveasfilename",return_value=str(backup)):
                    app.backup()
                self.assertEqual(backup.read_bytes(),vault.vault_file.read_bytes())
                app.search.set("notfound")
                self.assertEqual(len(app.tree.get_children()),0)
                app.search.set("example")
                item = app.tree.get_children()[0]
                app.tree.selection_set(item)
                app.select()
                self.assertEqual(app.password_field.cget("show"),"*")
                app.reveal()
                self.assertEqual(app.password_field.cget("show"),"")
                app.service.set("example.invalid")
                app.password.set("replacement")
                with patch("desktop.messagebox.askyesno",return_value=False):
                    app.save()
                self.assertEqual(vault.get_password("example.invalid")["password"],secret)
                now[0] += 6
                app.activity()
                self.assertFalse(vault.is_unlocked)
                self.assertIsNone(app.password)
                self.assertEqual(app.master.get(),"")
                app.master.set("synthetic long master password")
                app.unlock()
                self.assertEqual(vault.get_password("example.invalid")["password"],secret)
                app.lock_screen()
                self.assertFalse(vault.is_unlocked)
            finally:
                app.close()
