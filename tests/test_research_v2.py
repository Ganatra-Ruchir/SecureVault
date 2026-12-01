import unittest
from research_v2 import feature_rows, counts, calibrate, fit, predict, NAMES


class ResearchV2Tests(unittest.TestCase):
    def test_causal_prefix(self):
        values=[float(i%50) for i in range(100)]
        self.assertEqual(feature_rows(values),feature_rows(values+[100.])[:-1])

    def test_budget_and_no_test_dependency(self):
        data=[(.1,0)]*95+[(.8,0)]*5+[(.7,1)]*10
        t=calibrate(data)
        self.assertLessEqual(counts(data,t)["fpr"],.05)
        self.assertEqual(counts(data,t)["recall"],1)
        self.assertIsNone(counts([(.1,0)],.5)["recall"])

    def test_train_and_predict(self):
        rows=[((0.,)*len(NAMES),0)]*40+[((2.,)*len(NAMES),1)]*40
        model=fit(rows)
        self.assertEqual(model,fit(rows))
        self.assertLess(predict(model,rows[0][0]),predict(model,rows[-1][0]))

    def test_invalid_cpu(self):
        for v in (True,101.,float("nan"),-1):
            with self.assertRaises(ValueError):
                feature_rows([v])
