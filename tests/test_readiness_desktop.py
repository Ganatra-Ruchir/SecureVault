import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

@unittest.skipUnless(os.environ.get("SECUREVAULT_GUI_TEST")=="1","requires graphical runner")
class ReadyDesktopTests(unittest.TestCase):
    def test_progress_switch_export_and_compact(self):
        import tkinter as tk
        from readiness_desktop import Ready
        from PIL import ImageGrab
        root=tk.Tk()
        try:
            app=Ready(root)
            root.geometry("720x560")
            root.update()
            app.toggle("backup",True)
            self.assertIn("1 of 6",app.count.get())
            app.picker.current(1)
            app.switch()
            self.assertIn("0 of 6",app.count.get())
            app.picker.current(0)
            app.switch()
            self.assertTrue(app.vars["backup"].get())
            self.assertEqual(len(app.tasks.winfo_children()),6)
            for i in range(4):
                app.picker.current(i)
                app.switch()
                root.update()
                self.assertGreaterEqual(app.detail.winfo_width(),200)
                self.assertTrue(all(line.winfo_ismapped() and line.winfo_height()>15 for line in app.tasks.winfo_children()))
            app.picker.current(0)
            app.switch()
            root.update()
            self.assertTrue(all(line.winfo_ismapped() and line.winfo_height()>15 for line in app.tasks.winfo_children()))
            with tempfile.TemporaryDirectory() as tmp:
                target=Path(tmp)/"generic.txt"
                with patch("readiness_desktop.filedialog.asksaveasfilename",return_value=str(target)):
                    app.export()
                self.assertEqual(target.read_text().count("[ ]"),6)
            out=Path(os.environ.get("SECUREVAULT_SCREENSHOTS","screenshots"))
            out.mkdir(exist_ok=True,parents=True)
            x,y=root.winfo_rootx(),root.winfo_rooty()
            ImageGrab.grab(bbox=(x,y,x+root.winfo_width(),y+root.winfo_height())).save(out/"ready-compact.png")
        finally:
            root.destroy()

    def test_verification_window_restore_and_policy(self):
        import tkinter as tk
        import shutil
        from readiness_desktop import Ready
        root=tk.Tk()
        try:
            app=Ready(root)
            app.open_checks()
            view=app.checks
            with tempfile.TemporaryDirectory() as tmp:
                p=Path(tmp)/"practice.txt"
                q=Path(tmp)/"copy.txt"
                with patch("ready_checks_view.filedialog.asksaveasfilename",return_value=str(p)):
                    view.create()
                self.assertIn("created",view.drill_status.get())
                shutil.copyfile(p,q)
                with patch("ready_checks_view.filedialog.askopenfilename",return_value=str(q)):
                    view.verify()
                self.assertIn("VERIFIED",view.drill_status.get())
                self.assertIn("0 of 6",app.count.get())
                with patch("ready_checks_view.lock_policy",return_value={"status":"configured","seconds":60}):
                    view.policy()
                self.assertIn("60 seconds",view.policy_status.get())
                root.update()
                self.assertTrue(view.verify_button.winfo_ismapped())
        finally:
            root.destroy()
