import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from forensic_engine import analyze_file, correlate, entropy, import_events, normalize_events, synthetic_events, MAX_FILE


class ForensicTests(unittest.TestCase):
    def test_binary_signature_hash_and_no_raw_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"sample.txt"
            content=b"%PDF-1.7\nsynthetic-private-marker"
            path.write_bytes(content)
            result=analyze_file(path)
            self.assertEqual(result["sha256"],hashlib.sha256(content).hexdigest())
            self.assertEqual(result["signature"],"PDF")
            self.assertEqual(result["size"],len(content))
            self.assertTrue(result["indicators"])
            self.assertNotIn("synthetic-private-marker",json.dumps(result))
            self.assertEqual(path.read_bytes(),content)

    def test_entropy_boundaries(self):
        self.assertEqual(entropy(b""),0)
        self.assertEqual(entropy(b"A"*100),0)
        self.assertAlmostEqual(entropy(bytes(range(256))),8)

    def test_file_limit_and_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"large.bin"
            with path.open("wb") as stream:
                stream.truncate(MAX_FILE+1)
            with self.assertRaises(ValueError):
                analyze_file(path)
            with self.assertRaises((ValueError,OSError)):
                analyze_file(tmp)

    def test_graph_and_provenance(self):
        result=correlate(list(reversed(synthetic_events())))
        self.assertEqual(len(result["timeline"]),6)
        self.assertEqual(len(result["nodes"]),4)
        self.assertEqual(len(result["edges"]),2)
        self.assertEqual(result["findings"][0]["event_ids"],["event-0","event-1","event-2","event-3"])
        self.assertIn("not causation",result["limitation"])

    def test_window_and_namespace(self):
        events=synthetic_events()
        events[3]["timestamp"]="2026-01-01T10:00:00Z"
        events[0]["actor"]=events[0]["asset"]
        result=correlate(events)
        self.assertEqual(result["findings"],[])
        self.assertIn("actor:demo-asset",{n["id"] for n in result["nodes"]})
        self.assertIn("asset:demo-asset",{n["id"] for n in result["nodes"]})

    def test_input_rejects_duplicates_unknown_fields_and_unzoned_time(self):
        base=synthetic_events()
        with self.assertRaises(ValueError):
            normalize_events(base+[base[0]])
        for key,value in (("timestamp","2026-01-01T10:00:00"),("actor","someone@example.com"),("password","synthetic")):
            rows=[dict(base[0])]
            rows[0][key]=value
            with self.assertRaises(ValueError):
                normalize_events(rows)

    def test_import_strict_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"events.json"
            path.write_text(json.dumps(synthetic_events()),encoding="utf8")
            self.assertEqual(len(import_events(path)),6)
            path.write_text('[{"id":"a","id":"b"}]',encoding="utf8")
            with self.assertRaises(ValueError):
                import_events(path)

    def test_equal_timestamps_are_not_ordered_causal_evidence(self):
        events=synthetic_events()
        for row in events[:4]:
            row["timestamp"]="2026-01-01T09:00:00Z"
        self.assertEqual(correlate(events)["findings"],[])

    def test_auth_review_does_not_mix_sources(self):
        rows=synthetic_events()
        rows[0]["source"]="different-source"
        self.assertEqual(correlate(rows)["findings"],[])

    def test_block_and_global_entropy_match_reference(self):
        from forensic_engine import entropy, BLOCK
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"mixed.bin"
            payload=b"A"*BLOCK+bytes(range(256))*10
            p.write_bytes(payload)
            result=analyze_file(p)
            self.assertEqual(result["entropy"],round(entropy(payload),4))
            self.assertEqual([b["entropy"] for b in result["blocks"]],[0.,8.])
            self.assertEqual(sum(b["length"] for b in result["blocks"]),len(payload))
