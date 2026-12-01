import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

@unittest.skipUnless(os.environ.get("SECUREVAULT_GUI_TEST")=="1","requires graphical runner")
class WorkbenchTests(unittest.TestCase):
    def test_synthetic_case_file_and_clear(self):
        import tkinter as tk
        from forensic_desktop import Workbench
        with tempfile.TemporaryDirectory() as tmp:
            root=tk.Tk()
            try:
                app=Workbench(root)
                root.update()
                app.demo()
                root.update()
                self.assertEqual(len(app.table.get_children()),6)
                self.assertEqual(len(app.case["findings"]),1)
                self.assertEqual([v.get() for v in app.graph_metrics],["2","2","2"])
                self.assertGreater(len(app.graph.find_all()),2)
                app.review_picker.current(1)
                app.show_selection()
                self.assertEqual(len(app.table.get_children()),4)
                app.inspect_node({"type":"actor","label":"demo-reviewer"})
                self.assertEqual(len(app.table.get_children()),1)
                app.review_picker.current(0)
                app.show_selection()
                self.assertEqual(len(app.table.get_children()),6)
                app.query.set("file_changed")
                self.assertEqual(len(app.table.get_children()),1)
                app.query.set("does-not-match")
                self.assertEqual(len(app.table.get_children()),0)
                app.query.set("")
                self.assertEqual(len(app.table.get_children()),6)
                app.node_choice.set("actor:demo-reviewer")
                app.open_node_choice()
                self.assertEqual(len(app.table.get_children()),1)
                path=Path(tmp)/"sample.bin"
                path.write_bytes(bytes(range(256))*8)
                with patch("forensic_desktop.filedialog.askopenfilename",return_value=str(path)):
                    app.select_file()
                root.update()
                self.assertEqual(app.binary["entropy"],8)
                self.assertIn("SHA-256",app.binary_text.get())
                self.assertIn("Structure:",app.binary_text.get())
                self.assertEqual(app.tabs.select(),str(app.binary_page))
                app.clear()
                self.assertIsNone(app.case)
                self.assertIsNone(app.binary)
                self.assertEqual([v.get() for v in app.graph_metrics],["0","0","0"])
                self.assertEqual(len(app.table.get_children()),0)
            finally:
                root.destroy()

    def test_case_tabs_archive_report_and_screenshots(self):
        import tkinter as tk
        from forensic_desktop import Workbench
        from PIL import ImageGrab
        from case_archive import open_case
        import json
        with tempfile.TemporaryDirectory() as tmp:
            root=tk.Tk()
            try:
                app=Workbench(root)
                app.demo()
                root.update()
                self.assertEqual(len(app.network_table.get_children()),1)
                app.roots.selection_set(0)
                app.update_recovery()
                self.assertIn("unresolved",app.recovery_text.get())
                archive=Path(tmp)/"sample.svx"
                password="synthetic independent archive phrase"
                with patch("case_ui.filedialog.asksaveasfilename",return_value=str(archive)), patch("case_ui.simpledialog.askstring",side_effect=[password,password]):
                    app.save_archive()
                self.assertEqual(len(open_case(archive,password)["events"]),6)
                app.clear()
                self.assertEqual(len(app.network_table.get_children()),0)
                with patch("case_ui.filedialog.askopenfilename",return_value=str(archive)), patch("case_ui.simpledialog.askstring",return_value=password):
                    app.open_archive()
                self.assertEqual(len(app.table.get_children()),6)
                self.assertEqual(len(app.network_table.get_children()),1)
                with patch("forensic_desktop.messagebox.askyesno",return_value=False):
                    app.confirm_replace(app.clear)
                self.assertEqual(len(app.table.get_children()),6)
                target=Path(tmp)/"report.json"
                with patch("case_ui.filedialog.asksaveasfilename",return_value=str(target)):
                    app.export_summary()
                self.assertEqual(json.loads(target.read_text())["event_count"],6)
                out=Path(os.environ.get("SECUREVAULT_SCREENSHOTS","screenshots"))
                out.mkdir(exist_ok=True,parents=True)
                for page,name in ((app.graph_page,"svx-graph"),(app.network_page,"svx-volume"),(app.recovery_page,"svx-recovery"),(app.report_page,"svx-brief")):
                    app.tabs.select(page)
                    root.update()
                    x,y=root.winfo_rootx(),root.winfo_rooty()
                    ImageGrab.grab(bbox=(x,y,x+root.winfo_width(),y+root.winfo_height())).save(out/(name+".png"))
                app.tabs.select(app.research.frame)
                root.update()
                self.assertEqual(len(app.research.table.get_children()),3)
                app.research.metric.set("false_positive_rate")
                app.research.draw()
                root.update()
                self.assertGreater(len(app.research.chart.find_all()),0)
                self.assertGreaterEqual(app.research.note.winfo_height(),app.research.note.winfo_reqheight())
                x,y=root.winfo_rootx(),root.winfo_rooty()
                ImageGrab.grab(bbox=(x,y,x+root.winfo_width(),y+root.winfo_height())).save(out/"svx-model-research.png")
                root.geometry("820x620")
                root.update()
                self.assertTrue(app.research.note.winfo_ismapped())
                self.assertGreaterEqual(app.research.note.winfo_height(),app.research.note.winfo_reqheight())
                self.assertGreaterEqual(app.research.table.winfo_height(),app.research.table.winfo_reqheight())
                app.tabs.select(app.graph_page)
                root.update()
                self.assertGreaterEqual(app.graph_footer.winfo_height(),app.graph_footer.winfo_reqheight())
                self.assertGreater(app.graph.winfo_height(),100)
                x,y=root.winfo_rootx(),root.winfo_rooty()
                ImageGrab.grab(bbox=(x,y,x+root.winfo_width(),y+root.winfo_height())).save(out/"svx-compact.png")
            finally:
                root.destroy()

    def test_casebook_working_copy_history_and_compact(self):
        import tkinter as tk
        from forensic_desktop import Workbench
        from PIL import ImageGrab
        with tempfile.TemporaryDirectory() as tmp:
            root=tk.Tk()
            try:
                app=Workbench(root)
                root.update()
                app.demo()
                app.casebook.capture()
                self.assertEqual(len(app.casebook.book["revisions"]),1)
                app.show_events(app.model["events"][:-1],"Synthetic revision")
                app.casebook.compare()
                self.assertIn("−1",app.casebook.details.get("1.0","end"))
                app.casebook.capture()
                self.assertEqual(len(app.casebook.book["revisions"]),2)
                app.casebook.tree.selection_set("1")
                with patch("casebook_view.messagebox.askyesno",return_value=True):
                    app.casebook.restore()
                self.assertEqual(len(app.model["events"]),6)
                self.assertEqual(len(app.casebook.book["revisions"]),2)
                app.tabs.select(app.casebook.frame)
                root.geometry("820x620")
                root.update()
                self.assertTrue(app.casebook.capture_button.winfo_ismapped())
                self.assertTrue(app.casebook.tree.bbox("1"))
                self.assertTrue(app.casebook.tree.bbox("2"))
                self.assertGreaterEqual(app.casebook.details.winfo_height(),90)
                self.assertGreaterEqual(app.casebook.capture_button.winfo_width(),app.casebook.capture_button.winfo_reqwidth())
                self.assertGreaterEqual(app.casebook.footer.winfo_height(),app.casebook.footer.winfo_reqheight())
                out=Path(os.environ.get("SECUREVAULT_SCREENSHOTS","screenshots"))
                out.mkdir(exist_ok=True,parents=True)
                x,y=root.winfo_rootx(),root.winfo_rooty()
                ImageGrab.grab(bbox=(x,y,x+root.winfo_width(),y+root.winfo_height())).save(out/"svx-casebook-compact.png")
                path=Path(tmp)/"synthetic.svxb"
                password="synthetic independent book phrase"
                with patch("casebook_view.messagebox.askyesno",return_value=True), patch("casebook_view.filedialog.asksaveasfilename",return_value=str(path)), patch("casebook_view.simpledialog.askstring",side_effect=[password,password]):
                    app.casebook.save()
                app.clear()
                self.assertEqual(len(app.casebook.book["revisions"]),0)
                with patch("casebook_view.filedialog.askopenfilename",return_value=str(path)), patch("casebook_view.simpledialog.askstring",return_value=password):
                    app.casebook.open()
                self.assertEqual(len(app.casebook.book["revisions"]),2)
                self.assertEqual(len(app.model["events"]),5)
            finally:
                root.destroy()

    def test_document_integrity_workflow(self):
        import tkinter as tk
        from forensic_desktop import Workbench
        from PIL import ImageGrab
        with tempfile.TemporaryDirectory() as tmp:
            root=tk.Tk()
            try:
                app=Workbench(root)
                view=app.integrity
                p=Path(tmp)/"policy.txt"
                p.write_text("approved synthetic policy")
                with patch("integrity_view.simpledialog.askstring",return_value="policy-01"),patch("integrity_view.filedialog.askopenfilename",return_value=str(p)):
                    view.select()
                with patch("integrity_view.messagebox.askyesno",return_value=True):
                    view.capture()
                self.assertEqual([v.get() for v in view.metrics],["0","0","1","0"])
                p.write_text("revised synthetic policy")
                with patch("integrity_view.simpledialog.askstring",return_value="policy-01"),patch("integrity_view.filedialog.askopenfilename",return_value=str(p)):
                    view.select()
                self.assertEqual([v.get() for v in view.metrics],["0","1","0","0"])
                self.assertEqual(len(view.tree.get_children()),1)
                root.geometry("820x620")
                app.tabs.select(view.frame)
                root.update()
                self.assertTrue(view.tree.bbox(view.tree.get_children()[0]))
                out=Path(os.environ.get("SECUREVAULT_SCREENSHOTS","screenshots"))
                out.mkdir(exist_ok=True,parents=True)
                x,y=root.winfo_rootx(),root.winfo_rooty()
                ImageGrab.grab(bbox=(x,y,x+root.winfo_width(),y+root.winfo_height())).save(out/"svx-integrity-compact.png")
            finally:
                root.destroy()
