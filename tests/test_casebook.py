import copy
import tempfile
import unittest
from pathlib import Path
from casebook import (empty_book,checkpoint,compare_cases,validate_book,save_book,open_book,MAX_REVISIONS)
from case_intelligence import empty_case,synthetic_flows,synthetic_recovery
from forensic_engine import synthetic_events


class CasebookTests(unittest.TestCase):
    def initial(self):
        return {"events":synthetic_events(),"flows":synthetic_flows(),"recovery":synthetic_recovery()}

    def test_revision_chain_and_comparison(self):
        a=self.initial()
        first=checkpoint(empty_book(),a,"2026-01-01T00:00:00Z")
        b=copy.deepcopy(a)
        b["events"][0]["kind"]="observation"
        b["events"].pop()
        second=checkpoint(first,b,"2026-01-01T00:01:00Z")
        self.assertEqual(len(first["revisions"]),1)
        self.assertEqual(second["revisions"][1]["previous"],first["revisions"][0]["sha256"])
        self.assertEqual(validate_book(second),second)
        delta=compare_cases(a,b)
        self.assertEqual(delta["events"],{"added":0,"removed":1,"changed":1,"unchanged":4})
        self.assertEqual(delta["event_review_delta"],-1)
        with self.assertRaises(ValueError):
            checkpoint(second,b)

    def test_tamper_and_reorder_rejected(self):
        a=self.initial()
        first=checkpoint(empty_book(),a)
        a["events"].pop()
        book=checkpoint(first,a)
        for mutate in (lambda b:b["revisions"].reverse(),
                       lambda b:b["revisions"][0]["model"]["events"].clear(),
                       lambda b:b["revisions"][1].update(previous="0"*64)):
            bad=copy.deepcopy(book)
            mutate(bad)
            with self.assertRaises(ValueError):
                validate_book(bad)

    def test_authenticated_archive_and_no_overwrite(self):
        book=checkpoint(empty_book(),self.initial())
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"case.svxb"
            password="synthetic casebook test password"
            save_book(path,book,password)
            raw=path.read_bytes()
            self.assertNotIn(b"demo-actor",raw)
            self.assertEqual(open_book(path,password),book)
            with self.assertRaises(ValueError):
                open_book(path,"synthetic wrong case password")
            with self.assertRaises(FileExistsError):
                save_book(path,book,password)
            self.assertEqual(raw,path.read_bytes())
            path.write_bytes(raw[:-1])
            with self.assertRaises(ValueError):
                open_book(path,password)

    def test_revision_bound(self):
        book=empty_book()
        for i in range(MAX_REVISIONS):
            model=empty_case()
            model["events"]=[{**synthetic_events()[0],"id":f"e-{i}"}]
            book=checkpoint(book,model)
        with self.assertRaises(ValueError):
            checkpoint(book,empty_case())
