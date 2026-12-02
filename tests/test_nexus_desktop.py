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
            self.assertTrue(all(b.winfo_ismapped() and b.winfo_height()>=b.winfo_reqheight() for b in app.home_buttons))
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

    def test_review_history_and_copy_workflow(self):
        import tkinter as tk
        from nexus_desktop import Nexus
        root=tk.Tk()
        try:
            app=Nexus(root)
            root.geometry("780x620")
            app.tabs.select(app.pages["history"])
            root.update()
            cycle=app.cycle
            with tempfile.TemporaryDirectory() as tmp:
                a,b=Path(tmp)/"one.txt",Path(tmp)/"two.txt"
                a.write_text("synthetic document")
                b.write_text("synthetic document")
                with patch("nexus_history_view.filedialog.askopenfilename",side_effect=[str(a),str(b)]):
                    cycle.compare()
                self.assertEqual(cycle.comparison,"match")
                cycle.capture()
                self.assertTrue(cycle.dirty)
                self.assertEqual(cycle.rows[0]["comparison"],"match")
                root.update()
                self.assertTrue(cycle.tree.bbox(cycle.tree.get_children()[0]))
                path=Path(tmp)/"history.svxn"
                password="synthetic review passphrase"
                with patch("nexus_history_view.filedialog.asksaveasfilename",return_value=str(path)),patch("nexus_history_view.simpledialog.askstring",side_effect=[password,password]):
                    cycle.save()
                self.assertFalse(cycle.dirty)
                cycle.clear()
                self.assertEqual(cycle.rows,[])
                with patch("nexus_history_view.filedialog.askopenfilename",return_value=str(path)),patch("nexus_history_view.simpledialog.askstring",return_value=password):
                    cycle.open()
                self.assertEqual(len(cycle.rows),1)
                self.assertIsNone(app.device_observation)
                self.assertIsNone(app.link_observation)
                from PIL import ImageGrab
                root.update()
                out=Path(os.environ.get("SECUREVAULT_SCREENSHOTS","screenshots"))
                out.mkdir(exist_ok=True,parents=True)
                x,y=root.winfo_rootx(),root.winfo_rooty()
                ImageGrab.grab(bbox=(x,y,x+root.winfo_width(),y+root.winfo_height())).save(out/"nexus-history.png")
        finally:
            root.destroy()

    def test_document_safe_end_to_end(self):
        import tkinter as tk
        from nexus_desktop import Nexus
        root=tk.Tk()
        try:
            app=Nexus(root)
            app.home_buttons[5].invoke()
            self.assertEqual(app.tabs.select(),str(app.pages["documents"]))
            view=app.document_safe
            with tempfile.TemporaryDirectory() as tmp:
                base=Path(tmp)
                source,archive,target=base/"sample.txt",base/"copy.svxd",base/"restored.txt"
                source.write_bytes(b"synthetic private file")
                password="synthetic document phrase"
                with patch("document_safe_view.filedialog.askopenfilename",return_value=str(source)),patch("document_safe_view.filedialog.asksaveasfilename",return_value=str(archive)),patch("document_safe_view.simpledialog.askstring",side_effect=[password,password]):
                    view.protect()
                self.assertIn("readback verified",view.status.get())
                with patch("document_safe_view.filedialog.askopenfilename",return_value=str(archive)),patch("document_safe_view.simpledialog.askstring",return_value=password):
                    view.verify()
                self.assertIn("Authenticated",view.status.get())
                with patch("document_safe_view.filedialog.askopenfilename",return_value=str(archive)),patch("document_safe_view.filedialog.asksaveasfilename",return_value=str(target)),patch("document_safe_view.messagebox.askyesno",return_value=True),patch("document_safe_view.simpledialog.askstring",return_value=password):
                    view.recover()
                self.assertEqual(target.read_bytes(),source.read_bytes())
                root.geometry("780x620")
                root.update()
                from PIL import ImageGrab
                out=Path(os.environ.get("SECUREVAULT_SCREENSHOTS","screenshots"))
                out.mkdir(exist_ok=True,parents=True)
                x,y=root.winfo_rootx(),root.winfo_rooty()
                ImageGrab.grab(bbox=(x,y,x+root.winfo_width(),y+root.winfo_height())).save(out/"nexus-document-safe.png")
        finally:
            root.destroy()

    def test_emergency_kit_workflow(self):
        import tkinter as tk
        from nexus_desktop import Nexus
        from PIL import ImageGrab
        root=tk.Tk()
        try:
            app=Nexus(root)
            app.document_safe.open_kit()
            kit=app.document_safe.kit
            with tempfile.TemporaryDirectory() as tmp:
                base=Path(tmp)
                a,b=base/"one.txt",base/"two.txt"
                a.write_bytes(b"synthetic one")
                b.write_bytes(b"synthetic two")
                archive=base/"kit.svxk"
                password="synthetic emergency phrase"
                with patch("emergency_kit_view.filedialog.askopenfilenames",return_value=(str(a),str(b))),patch("emergency_kit_view.filedialog.asksaveasfilename",return_value=str(archive)),patch("emergency_kit_view.simpledialog.askstring",side_effect=[password,password]):
                    kit.create()
                self.assertIn("2 documents",kit.status.get())
                with patch("emergency_kit_view.filedialog.askopenfilename",return_value=str(archive)),patch("emergency_kit_view.simpledialog.askstring",return_value=password):
                    kit.verify()
                self.assertEqual(len(kit.tree.get_children()),2)
                root.update()
                self.assertTrue(kit.tree.bbox(kit.tree.get_children()[0]))
                out=Path(os.environ.get("SECUREVAULT_SCREENSHOTS","screenshots"))
                out.mkdir(exist_ok=True,parents=True)
                w=kit.window
                x,y=w.winfo_rootx(),w.winfo_rooty()
                ImageGrab.grab(bbox=(x,y,x+w.winfo_width(),y+w.winfo_height())).save(out/"nexus-emergency-kit.png")
                with patch("emergency_kit_view.filedialog.askopenfilename",return_value=str(archive)),patch("emergency_kit_view.filedialog.askdirectory",return_value=str(base)),patch("emergency_kit_view.messagebox.askyesno",return_value=True),patch("emergency_kit_view.simpledialog.askstring",return_value=password):
                    kit.recover()
                self.assertIn("2/2",kit.status.get())
                folder=next(base.glob("SecureVault-recovered-*"))
                self.assertEqual((folder/"01-one.txt").read_bytes(),a.read_bytes())
                self.assertEqual((folder/"02-two.txt").read_bytes(),b.read_bytes())
        finally:
            root.destroy()

    def test_recovery_rehearsal(self):
        import tkinter as tk
        from nexus_desktop import Nexus
        from rehearsal import SCENARIOS
        from PIL import ImageGrab
        root=tk.Tk()
        try:
            app=Nexus(root)
            app.home_buttons[4].invoke()
            view=app.rehearsal
            self.assertIn("5 unknown",view.summary.get())
            view.answers["backup"].set("yes")
            view.answers["restore"].set("no")
            view.refresh()
            self.assertIn("1 reported ready",view.summary.get())
            self.assertIn("1 practice",view.summary.get())
            view.scenario.set(SCENARIOS["files"][0])
            view.refresh()
            self.assertEqual(len(view.tree.get_children()),4)
            with tempfile.TemporaryDirectory() as tmp:
                path=Path(tmp)/"blank.txt"
                with patch("rehearsal_view.filedialog.asksaveasfilename",return_value=str(path)):
                    view.export()
                self.assertIn("No personal answers included",path.read_text(encoding="utf8"))
            view.reset()
            self.assertIn("4 unknown",view.summary.get())
            root.update()
            self.assertTrue(view.tree.bbox(view.tree.get_children()[0]))
            out=Path(os.environ.get("SECUREVAULT_SCREENSHOTS","screenshots"))
            out.mkdir(exist_ok=True,parents=True)
            w=view.window
            x,y=w.winfo_rootx(),w.winfo_rooty()
            ImageGrab.grab(bbox=(x,y,x+w.winfo_width(),y+w.winfo_height())).save(out/"nexus-rehearsal.png")
        finally:
            root.destroy()

    def test_message_assistant_workflow(self):
        import tkinter as tk
        from nexus_desktop import Nexus
        from PIL import ImageGrab
        root=tk.Tk()
        try:
            app=Nexus(root)
            app.tabs.select(app.pages["scam"])
            app.open_message()
            view=app.message_review
            view.input.insert("1.0","Unexpected request for a verification code. PRIVATE-SYNTHETIC")
            view.run()
            self.assertEqual(app.message_observation,"review")
            self.assertIn("Warning signs",view.status.get())
            self.assertNotIn("PRIVATE-SYNTHETIC",view.result.get("1.0","end"))
            self.assertEqual(view.input.get("1.0","end-1c"),"")
            root.update()
            out=Path(os.environ.get("SECUREVAULT_SCREENSHOTS","screenshots"))
            out.mkdir(exist_ok=True,parents=True)
            w=view.window
            x,y=w.winfo_rootx(),w.winfo_rooty()
            ImageGrab.grab(bbox=(x,y,x+w.winfo_width(),y+w.winfo_height())).save(out/"nexus-message-review.png")
            view.clear()
            self.assertIsNone(app.message_observation)
        finally:
            root.destroy()

    def test_shared_evidence_actions(self):
        import tkinter as tk
        from nexus_desktop import Nexus
        root=tk.Tk()
        try:
            app=Nexus(root)
            app.message_result("review")
            app.url.set("https://example.invalid")
            app.inspect()
            self.assertEqual(app.evidence.actions()[0].evidence,("message",))
            app.show_evidence()
            root.update()
            self.assertTrue(app.evidence_window.winfo_ismapped())
            app.message_result(None)
            self.assertNotEqual(app.evidence.actions()[0].id,"verify_request")
        finally:
            root.destroy()

    def test_incident_case_checkpoint_workflow(self):
        import tkinter as tk
        from nexus_desktop import Nexus
        root=tk.Tk()
        try:
            app=Nexus(root)
            app.message_result("review")
            app.open_incident()
            v=app.incident
            v.new()
            v.done["verify_request"].set(True)
            v.capture()
            self.assertEqual(v.case["checkpoints"][-1]["reported_done"],["verify_request"])
            with tempfile.TemporaryDirectory() as tmp:
                path=Path(tmp)/"incident.svxsc"
                password="synthetic independent case phrase"
                with patch("sentinel_case_view.filedialog.asksaveasfilename",return_value=str(path)),patch("sentinel_case_view.simpledialog.askstring",side_effect=[password,password]):
                    v.save()
                self.assertFalse(v.dirty)
                app.message_result(None)
                with patch("sentinel_case_view.filedialog.askopenfilename",return_value=str(path)),patch("sentinel_case_view.simpledialog.askstring",return_value=password):
                    v.open()
                self.assertEqual(len(v.case["checkpoints"]),2)
                self.assertNotIn("message",{r.source for r in app.evidence.records()})
        finally:
            root.destroy()
