import tempfile
import unittest
from pathlib import Path
from integrity_cli import main


class IntegrityCLITests(unittest.TestCase):
    def test_repeatable_review_and_failure_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            a=root/"approved.txt"
            b=root/"second.txt"
            a.write_text("synthetic document")
            b.write_text("synthetic second document")
            base=root/"baseline.svxi"
            report=root/"report.json"
            password="synthetic integrity password"
            messages=[]
            opts={"hidden":lambda _:password,"write":messages.append}
            items=["--item","doc-a",str(a),"--item","doc-b",str(b)]
            self.assertEqual(main(["capture",str(base),"--approved",*items],**opts),0)
            self.assertEqual(main(["review",str(base),*items],**opts),0)
            a.write_text("synthetic edited document")
            self.assertEqual(main(["review",str(base),*items,"--report",str(report)],**opts),2)
            self.assertTrue(report.is_file())
            self.assertEqual(main(["review",str(base),"--item","doc-b",str(b)],**opts),2)
            self.assertEqual(main(["review",str(base),*items,"--report",str(report)],**opts),1)
            self.assertEqual(main(["capture",str(base),"--approved",*items],**opts),1)
            self.assertEqual(main(["review",str(base),*items],hidden=lambda _:"wrong",write=messages.append),1)
            self.assertNotIn("synthetic edited document"," ".join(messages))

    def test_duplicate_label_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            p=root/"demo.txt"
            p.write_text("demo")
            result=main(["capture",str(root/"baseline"),"--approved","--item","doc",str(p),"--item","doc",str(p)],hidden=lambda _:"synthetic integrity password",write=lambda _:None)
            self.assertEqual(result,1)
            self.assertFalse((root/"baseline").exists())
