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
                vault.add_password("second.invalid","demo","short",category="Work")
                vault.add_password("third.invalid","demo","short",category="Work")
                app.refresh()
                app.set_filter("Review")
                self.assertEqual(len(app.tree.get_children()),2)
                app.set_filter("Reused")
                self.assertEqual(len(app.tree.get_children()),2)
                app.set_filter("All")
                app.category_filter.set("Work")
                app.refresh()
                self.assertEqual(len(app.tree.get_children()),2)
                app.category_filter.set("All categories")
                app.refresh()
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

    def test_render_and_layout_synthetic(self):
        import tkinter as tk
        from desktop import Desktop
        from PIL import ImageGrab
        with tempfile.TemporaryDirectory() as tmp:
            root=tk.Tk()
            vault=SecureVault(Path(tmp)/"demo.enc")
            app=Desktop(root,vault)
            try:
                root.update()
                out=Path(os.environ.get("SECUREVAULT_SCREENSHOTS","screenshots"))
                out.mkdir(parents=True,exist_ok=True)
                def capture(name):
                    root.update_idletasks()
                    root.update()
                    x,y=root.winfo_rootx(),root.winfo_rooty()
                    ImageGrab.grab(bbox=(x,y,x+root.winfo_width(),y+root.winfo_height())).save(out/name)
                capture("locked.png")
                app.motion.set(True)
                art=app.body.winfo_children()[0]
                app.animate_art(art)
                self.assertIsNotNone(app.animation_timer)
                password="synthetic master password"
                app.master.set(password)
                app.confirm.set(password)
                app.unlock()
                self.assertIsNone(app.animation_timer)
                vault.add_password("Notes.example","demo","synthetic-long-unique-entry",category="Personal")
                vault.add_password("Mail.example","demo","short",category="Work")
                vault.add_password("Calendar.example","demo","short",category="Work")
                app.refresh()
                self.assertEqual(app.chart_data,(3,2))
                capture("workspace.png")
                app.set_filter("Review")
                item=app.tree.get_children()[0]
                app.tree.selection_set(item)
                app.select()
                self.assertEqual(app.editor_title.cget("text"),"Edit entry")
                capture("review.png")
                app.new_entry()
                app.set_filter("All")
                for width,height in ((800,650),(1120,760)):
                    root.geometry(f"{width}x{height}")
                    root.update()
                    self.assertGreater(app.tree.winfo_width(),100)
                    self.assertGreater(app.password_field.winfo_width(),100)
                    self.assertLessEqual(app.password_field.winfo_rootx()+app.password_field.winfo_width(),root.winfo_rootx()+root.winfo_width())
                    self.assertLessEqual(app.password_field.winfo_rooty()+app.password_field.winfo_height(),root.winfo_rooty()+root.winfo_height())
                    for control in [*app.fields, app.save_button, app.generate_button, app.reveal_button, app.result_label, app.status_label]:
                        self.assertTrue(control.winfo_ismapped())
                        self.assertGreaterEqual(control.winfo_height(),control.winfo_reqheight(),str(control))
                        self.assertGreaterEqual(control.winfo_width(),control.winfo_reqwidth()-30,str(control))
                        self.assertLessEqual(control.winfo_rooty()+control.winfo_height(),root.winfo_rooty()+root.winfo_height())
                    heights=[b.winfo_height() for b in app.metric_buttons.values()]
                    self.assertEqual(min(heights),max(heights))
                root.geometry("800x650")
                app.search.set("no matching synthetic service")
                root.update()
                self.assertEqual(app.result_text.get(),"No matching entries")
                self.assertGreaterEqual(app.result_label.winfo_height(),app.result_label.winfo_reqheight())
                app.search.set("")
                capture("compact.png")
                app.lock_screen()
                self.assertFalse(vault.is_unlocked)
                self.assertEqual(app.visible,{})
                self.assertIsNone(app.password)
            finally:
                app.close()

    def test_desktop_rekey_and_open_only_after_removal(self):
        import tkinter as tk
        from desktop import Desktop
        with tempfile.TemporaryDirectory() as tmp:
            root=tk.Tk()
            vault=SecureVault(Path(tmp)/"demo.enc")
            app=Desktop(root,vault)
            old="synthetic original master password"
            new="synthetic replacement master password"
            try:
                app.master.set(old)
                app.confirm.set(old)
                app.unlock()
                self.assertTrue(vault.is_unlocked)
                vault.add_password("example.invalid","demo","synthetic")
                before=vault.vault_file.read_bytes()
                with patch("desktop.messagebox.askyesno",return_value=True), patch("desktop.simpledialog.askstring",side_effect=[old,new,"mismatch"]):
                    app.rekey()
                self.assertEqual(vault.vault_file.read_bytes(),before)
                with patch("desktop.messagebox.askyesno",return_value=True), patch("desktop.simpledialog.askstring",side_effect=[old,new,new]):
                    app.rekey()
                self.assertFalse(vault.is_unlocked)
                app.master.set(old)
                app.unlock()
                self.assertFalse(vault.is_unlocked)
                app.master.set(new)
                app.unlock()
                self.assertTrue(vault.is_unlocked)
                self.assertEqual(vault.get_password("example.invalid")["password"],"synthetic")
                app.lock_screen()
                vault.vault_file.unlink()
                app.master.set(new)
                app.unlock()
                self.assertFalse(vault.is_unlocked)
                self.assertFalse(vault.vault_file.exists())
            finally:
                app.close()

    def test_locked_backup_recovery_workflow(self):
        import tkinter as tk
        from desktop import Desktop
        with tempfile.TemporaryDirectory() as tmp:
            root=tk.Tk()
            path=Path(tmp)/"original.enc"
            password="synthetic backup master phrase"
            vault=SecureVault(path)
            self.assertTrue(vault.unlock(password))
            vault.add_password("example.invalid","demo","synthetic")
            vault.lock()
            before=path.read_bytes()
            app=Desktop(root,vault,create_mode=False)
            target=Path(tmp)/"recovered.enc"
            try:
                with patch("desktop.filedialog.askopenfilename",return_value=str(path)), patch("desktop.simpledialog.askstring",return_value=password), patch("desktop.messagebox.askyesno",return_value=True), patch("desktop.filedialog.asksaveasfilename",return_value=str(target)):
                    app.recover_backup()
                self.assertFalse(vault.is_unlocked)
                self.assertEqual(path.read_bytes(),before)
                self.assertEqual(target.read_bytes(),before)
                self.assertIn("restored",app.status.get())
            finally:
                app.close()

    def test_explicit_create_and_open_modes_cannot_switch(self):
        import tkinter as tk
        from desktop import Desktop
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"existing.enc"
            password="synthetic mode test passphrase"
            original=SecureVault(path)
            self.assertTrue(original.unlock(password))
            original.lock()
            raw=path.read_bytes()
            root=tk.Tk()
            app=Desktop(root,SecureVault(path),create_mode=True)
            try:
                app.master.set(password)
                app.confirm.set(password)
                app.unlock()
                self.assertFalse(app.vault.is_unlocked)
                self.assertEqual(path.read_bytes(),raw)
            finally:
                app.close()
            root=tk.Tk()
            missing=Path(tmp)/"missing.enc"
            app=Desktop(root,SecureVault(missing),create_mode=False)
            try:
                app.master.set(password)
                app.unlock()
                self.assertFalse(app.vault.is_unlocked)
                self.assertFalse(missing.exists())
            finally:
                app.close()

    def test_locked_screen_sv3_copy_migration(self):
        import tkinter as tk
        from desktop import Desktop
        from vault import MAGIC_V3
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            source,target=p/"original.enc",p/"upgraded.enc"
            vault=SecureVault(source)
            old,new="synthetic source passphrase","synthetic upgraded passphrase"
            self.assertTrue(vault.unlock(old))
            vault.add_password("synthetic.invalid","demo","test-only")
            before=source.read_bytes()
            vault.lock()
            root=tk.Tk()
            app=Desktop(root,vault)
            try:
                with patch("desktop.messagebox.askyesno",return_value=True),patch("desktop.filedialog.asksaveasfilename",return_value=str(target)),patch("desktop.simpledialog.askstring",side_effect=[old,new,new]):
                    app.migrate_copy()
                self.assertIn("Upgraded copy verified",app.status.get())
                self.assertEqual(source.read_bytes(),before)
                self.assertFalse(vault.is_unlocked)
                self.assertTrue(target.read_bytes().startswith(MAGIC_V3))
                self.assertTrue(SecureVault(target).unlock(new,create=False))
            finally:
                app.close()
