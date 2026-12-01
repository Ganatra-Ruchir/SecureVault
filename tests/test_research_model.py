import unittest
from research_model import features, fit, score, evaluate


class ModelTests(unittest.TestCase):
    def test_causality(self):
        v=[float(i%4) for i in range(30)]
        self.assertEqual(features(v),features(v+[99999.])[:len(features(v))])

    def test_models_fit_and_reproducibility(self):
        rows=[((-2.,0.,.1),0)]*30+[((2.,0.,.1),1)]*30
        for kind in ("logistic","mlp"):
            model=fit(rows,kind)
            self.assertEqual(model,fit(rows,kind))
            self.assertLess(score(model,rows[0][0]),score(model,rows[-1][0]))
            self.assertEqual(evaluate(rows,model)["tp"],30)

    def test_invalid_values(self):
        for value in (float("nan"),float("inf"),-1,True):
            with self.assertRaises(ValueError):
                features([value])

    def test_equal_timestamp_aggregation(self):
        import tempfile
        from pathlib import Path
        from research_model import read_points
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"series.csv"
            p.write_text("timestamp,value\n2020-01-01 00:00:00,2\n2020-01-01 00:00:00,4\n2020-01-01 00:01:00,8\n")
            times,values,collapsed=read_points(p)
            self.assertEqual(values,[3.,8.])
            self.assertEqual(collapsed,1)
            self.assertLess(times[0],times[1])
