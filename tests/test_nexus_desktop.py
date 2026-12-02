import os
import time
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

@unittest.skipUnless(os.environ.get("SECUREVAULT_GUI_TEST")=="1","requires graphical runner")
class NexusDesktopTests(unittest.TestCase):
    def test_navigation_and_compact(self):
        import tkinter as tk
        from nexus_desktop import Nexus
        from PIL import ImageGrab
        root=tk.Tk()
        try:
            app=Nexus(root)
            root.geometry("780x620")
            root.update()
            self.assertTrue(all(b.winfo_ismapped() and b.winfo_height()>20 for b in app.home_buttons))
            app.home_buttons[1].invoke()
            self.assertEqual(app.tabs.select(),str(app.pages["scam"]))
            app.url.set("http://example.invalid")
            app.inspect()
            self.assertIn("HTTP",app.link_result.get())
            self.assertEqual(app.url.get(),"")
            app.tabs.select(app.pages["device"])
            with patch("nexus_desktop.device_review",return_value={"firewall":{"Domain":True,"Private":False,"Public":True},"lock":{"status":"configured","seconds":60}}):
                app.run_device()
                end=time.monotonic()+3
                while app.device_pending and time.monotonic()<end:
                    root.update()
                    time.sleep(.01)
            self.assertFalse(app.device_pending)
            self.assertIn("Private: not enabled",app.device_result.get())
            app.tabs.select(app.pages["privacy"])
            app.privacy_done[0].set(True)
            app.update_privacy()
            self.assertIn("1 of 6",app.privacy_count.get())
            app.tabs.select(app.pages["review"])
            root.update()
            self.assertGreaterEqual(len(app.action_body.winfo_children()),3)
            with tempfile.TemporaryDirectory() as tmp:
                p=Path(tmp)/"plan.txt"
                with patch("nexus_desktop.filedialog.asksaveasfilename",return_value=str(p)):
                    app.save_review()
                self.assertTrue(p.is_file())
            with patch("nexus_desktop.launch") as start:
                start.return_value.poll.return_value=None
                app.open_workspace("ready")
                app.open_workspace("ready")
                start.assert_called_once_with("ready")
            app.tabs.select(app.pages["home"])
            app.status.set("Review your next steps in Action plan.")
            root.update()
            out=Path(os.environ.get("SECUREVAULT_SCREENSHOTS","screenshots"))
            out.mkdir(exist_ok=True,parents=True)
            x,y=root.winfo_rootx(),root.winfo_rooty()
            ImageGrab.grab(bbox=(x,y,x+root.winfo_width(),y+root.winfo_height())).save(out/"nexus-compact.png")
            app.tabs.select(app.pages["review"])
            root.update()
            ImageGrab.grab(bbox=(x,y,x+root.winfo_width(),y+root.winfo_height())).save(out/"nexus-action-plan.png")
        finally:
            root.destroy()
