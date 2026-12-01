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
                self.assertGreater(len(app.graph.find_all()),2)
                app.review_picker.current(1)
                app.show_selection()
                self.assertEqual(len(app.table.get_children()),4)
                app.inspect_node({"type":"actor","label":"demo-reviewer"})
                self.assertEqual(len(app.table.get_children()),1)
                app.review_picker.current(0)
                app.show_selection()
                self.assertEqual(len(app.table.get_children()),6)
                path=Path(tmp)/"sample.bin"
                path.write_bytes(bytes(range(256))*8)
                with patch("forensic_desktop.filedialog.askopenfilename",return_value=str(path)):
                    app.select_file()
                root.update()
                self.assertEqual(app.binary["entropy"],8)
                self.assertIn("SHA-256",app.binary_text.get())
                self.assertEqual(app.tabs.select(),str(app.binary_page))
                app.clear()
                self.assertIsNone(app.case)
                self.assertIsNone(app.binary)
                self.assertEqual(len(app.table.get_children()),0)
            finally:
                root.destroy()
