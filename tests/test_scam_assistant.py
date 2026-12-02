import unittest
import tempfile
import zipfile
from pathlib import Path
from scam_benchmark import load
from scam_assistant import review_message
from scam_benchmark import evaluate


class MessageReviewTests(unittest.TestCase):
    def test_plain_language_and_privacy(self):
        result=review_message("Unexpected request for a verification code. Reference: PRIVATE-SYNTHETIC")
        self.assertEqual(result["status"],"review")
        self.assertIn("Sensitive information mentioned",str(result))
        self.assertNotIn("PRIVATE-SYNTHETIC",str(result))
        self.assertEqual(review_message("See you at lunch")["status"],"inconclusive")
        self.assertEqual(review_message("https://example.invalid")["status"],"inconclusive")
        self.assertEqual(review_message("http://example.invalid")["status"],"review")
        for text in (""," "*5,"a"*4097,"\x00"):
            with self.assertRaises(ValueError):
                review_message(text)

    def test_metrics_and_no_safety_claim(self):
        r=evaluate([("spam","urgent"),("ham","urgent"),("spam","hello"),("ham","hello")])
        self.assertEqual(r["counts"],dict(tp=1,fp=1,tn=1,fn=1))
        self.assertEqual(r["precision"],.5)
        self.assertEqual(r["recall"],.5)
        self.assertEqual(r["false_positive_rate"],.5)
        self.assertEqual(r["f1"],.5)

    def test_unicode_and_bounded_link_review(self):
        self.assertEqual(review_message("ＵＲＧＥＮＴ")["status"],"review")
        self.assertEqual(review_message("https://example.invalid "*11)["status"],"inconclusive")
        self.assertIn("Additional links not reviewed",str(review_message("https://example.invalid "*11)))
        self.assertNotIn("example.invalid",str(review_message("http://example.invalid")))

    def test_corpus_pin_and_invalid_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"other.zip"
            with zipfile.ZipFile(path,"w") as z:
                z.writestr("SMSSpamCollection","spam\tSynthetic\n")
            with self.assertRaisesRegex(ValueError,"SHA-256 mismatch"):
                load(path)
        r=evaluate([("spam",""),("ham","hello")])
        self.assertEqual(r["counts"],dict(tp=0,fp=0,tn=1,fn=1))
        self.assertEqual(r["invalid_by_label"],{"ham":0,"spam":1})
        self.assertEqual(r["evaluated"],2)
