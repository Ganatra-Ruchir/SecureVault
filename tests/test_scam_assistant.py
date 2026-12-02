import tempfile
import unittest
import zipfile
from pathlib import Path
from scam_assistant import review_message,MAX_TEXT
from scam_benchmark import evaluate_zip


class ScamAssistantTests(unittest.TestCase):
    def test_findings_explain_without_echoing_input(self):
        result=review_message("Synthetic example: urgent payment; verification code; https://example.invalid/private")
        self.assertEqual(result["status"],"review")
        self.assertTrue({"pressure","payment","secrets","link"}<={r["id"] for r in result["findings"]})
        self.assertNotIn("example.invalid",str(result))
        self.assertNotIn("Synthetic example",str(result))
        self.assertTrue(all(r["advice"] for r in result["findings"]))

    def test_unknown_is_not_safe_and_bound(self):
        self.assertEqual(review_message("See you tomorrow")["status"],"inconclusive")
        self.assertIn("not proof",review_message("See you tomorrow")["limitation"])
        self.assertEqual(review_message(" ")["status"],"unavailable")
        self.assertEqual(review_message("x"*(MAX_TEXT+1))["status"],"unavailable")

    def test_aggregate_evaluation_math_and_deduplication(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"fixture.zip"
            with zipfile.ZipFile(path,"w") as z:
                z.writestr("SMSSpamCollection","spam\turgent payment\nspam\turgent payment\nspam\tHello there\nham\tSee you tomorrow\nham\tPayment receipt\n")
            r=evaluate_zip(path)
            self.assertEqual(r["counts"],{"tp":1,"fp":1,"tn":1,"fn":1})
            self.assertEqual(r["deduplicated_records"],4)
            self.assertEqual(r["f1"],.5)
            self.assertEqual(r["balanced_accuracy"],.5)
            self.assertNotIn("Payment receipt",str(r))
