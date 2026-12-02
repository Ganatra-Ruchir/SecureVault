import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from ml.eval.harness import load_predictions, report


class EvaluationHarnessTests(unittest.TestCase):
    def test_fixed_threshold_and_grouped_metrics(self):
        rows=[]
        for i,(p,y,lang,kind) in enumerate(((.9,1,"hi","kyc"),(.8,0,"en","transactional"),(.4,1,"hi","kyc"),(.1,0,"en","personal"))):
            rows.append(dict(id=str(i),campaign="c"+str(i),label=y,language=lang,type=kind,probability=p))
        result=report(rows,.5)
        self.assertEqual(result["overall"]["recall"],.5)
        self.assertEqual(result["overall"]["fpr"],.5)
        self.assertEqual(result["by_language"]["hi"]["n"],2)
        self.assertIsNone(result["by_language"]["gu"]["recall"])
        self.assertAlmostEqual(result["overall"]["average_precision"],(1+2/3)/2)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"predictions.jsonl"
            raw="\n".join(json.dumps(x) for x in rows).encode()
            path.write_bytes(raw)
            self.assertEqual(load_predictions(path,hashlib.sha256(raw).hexdigest()),rows)
            with self.assertRaises(ValueError):
                load_predictions(path,"0"*64)
            raw+=b"\n"+json.dumps(rows[0]).encode()
            path.write_bytes(raw)
            with self.assertRaises(ValueError):
                load_predictions(path,hashlib.sha256(raw).hexdigest())
