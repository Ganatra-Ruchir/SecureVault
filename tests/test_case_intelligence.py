import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from case_intelligence import (analyze_flows, normalize_flows, recovery_status,
    normalize_recovery, synthetic_flows, synthetic_recovery, empty_case,
    export_report, report, canonical_bytes)
from case_archive import save_case, open_case
from forensic_engine import synthetic_events


class CaseTests(unittest.TestCase):
    def case(self):
        return {"events":synthetic_events(),"flows":synthetic_flows(),"recovery":synthetic_recovery()}

    def test_volume_prior_only(self):
        result=analyze_flows(synthetic_flows())
        self.assertEqual([x["id"] for x in result["review"]],["flow-11"])
        self.assertGreater(result["insufficient_baseline"],0)
        self.assertEqual(result["review"][0]["baseline_count"],11)

    def test_zero_variation_and_equal_timestamps_not_scored(self):
        rows=synthetic_flows()[:12]
        for r in rows:
            r["bytes"]=100
            r["timestamp"]="2026-01-01T10:00:00Z"
        rows[-1]["bytes"]=90000
        self.assertEqual(analyze_flows(rows)["review"],[])
        self.assertEqual(analyze_flows(rows)["insufficient_baseline"],12)

    def test_invalid_flow(self):
        for key,value in (("bytes",True),("bytes",-1),("protocol",[]),("payload","secret")):
            row=dict(synthetic_flows()[0]); row[key]=value
            with self.assertRaises(ValueError):
                normalize_flows([row])
        row=synthetic_flows()[0]
        with self.assertRaises(ValueError):
            normalize_flows([row,row])

    def test_recovery_alternatives_and_dependencies(self):
        model=synthetic_recovery()
        self.assertEqual(len(recovery_status(model)["recoverable"]),3)
        self.assertEqual(recovery_status(model,["demo-device"])["unresolved"],["demo-calendar"])
        self.assertEqual(len(recovery_status(model,model["roots"])["unresolved"]),3)

    def test_unseeded_cycle(self):
        model={"roots":["r"],"accounts":[{"id":"a","methods":[["b"]]},{"id":"b","methods":[["a"]]}]}
        self.assertEqual(recovery_status(model)["unresolved"],["a","b"])
        with self.assertRaises(ValueError):
            recovery_status(model,["a"])
        model["accounts"][0]["methods"]=[["missing"]]
        with self.assertRaises(ValueError):
            normalize_recovery(model)

    def test_report_aggregate_only_and_digest(self):
        result=report(self.case())
        self.assertEqual(result["event_review_count"],1)
        self.assertEqual(result["flow_review_count"],1)
        self.assertNotIn("demo-actor",json.dumps(result))
        self.assertNotIn("flow-11",json.dumps(result))
        checksum=result.pop("report_sha256")
        self.assertEqual(checksum,hashlib.sha256(canonical_bytes(result)).hexdigest())
        self.assertEqual(report(self.case()),report(self.case()))
        self.assertEqual(report(empty_case())["event_count"],0)

    def test_archive_roundtrip_wrong_key_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/"demo.svx"
            password="synthetic independent case phrase"
            save_case(target,self.case(),password)
            raw=target.read_bytes()
            self.assertNotIn(b"demo-actor",raw)
            self.assertEqual(report(open_case(target,password)),report(self.case()))
            with self.assertRaises(ValueError):
                open_case(target,"synthetic incorrect case phrase")
            with self.assertRaises(FileExistsError):
                save_case(target,self.case(),password)
            self.assertEqual(target.read_bytes(),raw)
            data=bytearray(raw);data[-10]^=1;target.write_bytes(data)
            with self.assertRaises(ValueError):
                open_case(target,password)

    def test_export_never_overwrites(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/"report.json"
            export_report(target,self.case())
            raw=target.read_bytes()
            self.assertEqual(json.loads(raw),report(self.case()))
            with self.assertRaises(FileExistsError):
                export_report(target,empty_case())
            self.assertEqual(target.read_bytes(),raw)

    def test_flow_review_does_not_mix_sources(self):
        rows=synthetic_flows()
        rows[11]["source"]="separate-source"
        self.assertFalse(analyze_flows(rows)["review"])
