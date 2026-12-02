import tempfile
import unittest
from pathlib import Path
from nexus_history import snapshot,append_review,save_history,open_history,compare_pair,MAX_REVIEWS


class HistoryTests(unittest.TestCase):
    def test_history_roundtrip_and_no_clobber(self):
        row=snapshot(None,None,0,1,created="2026-01-01T00:00:00Z")
        rows=append_review([],row)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"review.svxn"
            password="synthetic review history phrase"
            save_history(path,rows,password)
            self.assertEqual(open_history(path,password),rows)
            self.assertNotIn(b"not_checked",path.read_bytes())
            with self.assertRaises(ValueError):
                open_history(path,"synthetic wrong passphrase")
            with self.assertRaises(FileExistsError):
                save_history(path,rows,password)
            path.write_bytes(path.read_bytes()[:-1])
            with self.assertRaises(ValueError):
                open_history(path,password)

    def test_validation_limits_and_unknown(self):
        row=snapshot({"firewall":{"Domain":True,"Private":None,"Public":True},"lock":{"status":"configured","seconds":60}},"review",1,3)
        self.assertEqual(row["device"],"unknown")
        self.assertNotIn("60",str({k:v for k,v in row.items() if k!="created"}))
        with self.assertRaises(ValueError):
            append_review([row]*MAX_REVIEWS,row)
        with self.assertRaises(ValueError):
            append_review([],dict(row,raw_url="example.invalid"))
        with self.assertRaises(ValueError):
            append_review([],dict(row,privacy=True))

    def test_explicit_pair_comparison(self):
        with tempfile.TemporaryDirectory() as tmp:
            a,b=Path(tmp)/"one.txt",Path(tmp)/"two.txt"
            a.write_bytes(b"synthetic approved file")
            b.write_bytes(a.read_bytes())
            self.assertEqual(compare_pair(a,a),"unavailable")
            self.assertEqual(compare_pair(a,b),"match")
            b.write_bytes(b"different")
            self.assertEqual(compare_pair(a,b),"different")
            b.unlink()
            self.assertEqual(compare_pair(a,b),"unavailable")
