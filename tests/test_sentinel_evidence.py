import itertools
import tempfile
import unittest
from pathlib import Path
from sentinel_evidence import Evidence,EvidenceSession,VOCAB


class EvidenceTests(unittest.TestCase):
    def test_closed_schema_and_state(self):
        s=EvidenceSession()
        for source,values in VOCAB.items():
            for value,state in values.items():
                r=s.put(source,value)
                self.assertEqual(r.state,state)
        self.assertEqual(len(s.records()),len(VOCAB))
        for source,value in (("raw_message","synthetic"),("message","https://example.invalid"),("privacy","verified")):
            with self.assertRaises(ValueError):
                s.put(source,value)
        with self.assertRaises(ValueError):
            Evidence("message","review","observed","2026-01-01T00:00:00+00:00")

    def test_action_references_all_combinations(self):
        keys=tuple(VOCAB)
        for values in itertools.product(*(tuple(VOCAB[k])+ (None,) for k in keys)):
            s=EvidenceSession()
            for k,v in zip(keys,values):
                if v is not None:
                    s.put(k,v)
            actions=s.actions()
            sources={r.source for r in s.records()}
            self.assertTrue(all(set(a.evidence)<=sources for a in actions))
            self.assertEqual(len({a.id for a in actions}),len(actions))
            warning=any(v in ("review","reported") for k,v in zip(keys,values) if k in ("message","link","warning_signs"))
            if warning:
                self.assertEqual(actions[0].priority,"before_acting")
            self.assertEqual(actions[-1].id,"restore_practice")

    def test_observations_and_export(self):
        s=EvidenceSession()
        s.ingest_device({"firewall":{"Domain":True,"Private":False,"Public":None},"lock":{"status":"unknown","seconds":None}})
        self.assertIn("firewall_review",[a.id for a in s.actions()])
        s.put("message","review")
        s.put("link","invalid")
        self.assertEqual(s.actions()[0].evidence,("message",))
        s.clear("message")
        self.assertEqual(s.actions()[0].id,"unknown_input")
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"plan.txt"
            s.export_plan(p)
            text=p.read_text(encoding="utf8")
            self.assertIn("not a security certification",text)
            self.assertNotIn("Private",text)
            self.assertNotIn("collected_at",text)
            with self.assertRaises(FileExistsError):
                s.export_plan(p)
