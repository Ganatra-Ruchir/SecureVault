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
