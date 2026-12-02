import itertools
import tempfile
import unittest
from pathlib import Path
from rehearsal import QUESTIONS,SCENARIOS,ANSWERS,evaluate,export_generic


class RehearsalTests(unittest.TestCase):
    def test_every_answer_combination_and_scenario(self):
        keys=[q[0] for q in QUESTIONS]
        for vals in itertools.product(ANSWERS,repeat=len(keys)):
            answers=dict(zip(keys,vals))
            for scenario,(_,required) in SCENARIOS.items():
                result=evaluate(answers,scenario)
                self.assertEqual(sum(result["counts"].values()),len(required))
                self.assertEqual(result["counts"]["reported_ready"],sum(answers[k]=="yes" for k in required))
                self.assertEqual(result["counts"]["needs_practice"],sum(answers[k]=="no" for k in required))
                self.assertEqual(result["counts"]["not_confirmed"],sum(answers[k]=="unknown" for k in required))

    def test_invalid_input_and_generic_export(self):
        with self.assertRaises(ValueError):
            evaluate({},"device")
        answers={q[0]:"yes" for q in QUESTIONS}
        with self.assertRaises(ValueError):
            evaluate(dict(answers,account="synthetic"),"device")
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"plan.txt"
            export_generic(path,"device")
            text=path.read_text(encoding="utf8")
            self.assertEqual(text.count("[ ]"),len(SCENARIOS["device"][1]))
            self.assertIn("No personal answers included",text)
            with self.assertRaises(FileExistsError):
                export_generic(path,"device")
