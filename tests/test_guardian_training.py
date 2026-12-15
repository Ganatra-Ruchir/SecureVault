import unittest
from datetime import date
from ml.train_baseline import split

class TrainingSeparationTests(unittest.TestCase):
    def sample(self):
        return [
            dict(id="1",campaign="a",date=date(2025,1,1),label=1,text="synthetic example one"),
            dict(id="2",campaign="b",date=date(2025,1,2),label=0,text="synthetic example two"),
            dict(id="3",campaign="c",date=date(2025,4,1),label=1,text="synthetic example three"),
            dict(id="4",campaign="d",date=date(2025,4,2),label=0,text="synthetic example four"),
        ]
    def test_separation_and_leakage_rejection(self):
        rows=self.sample()
        a,b,n=split(rows,date(2025,2,1))
        self.assertEqual((len(a),len(b),n),(2,2,0))
        rows[3]["campaign"]="a"
        with self.assertRaisesRegex(ValueError,"Campaign leakage"):
            split(rows,date(2025,2,1))
        rows=self.sample()
        rows[3]["text"]=rows[0]["text"].upper()
        with self.assertRaisesRegex(ValueError,"text leakage"):
            split(rows,date(2025,2,1))
