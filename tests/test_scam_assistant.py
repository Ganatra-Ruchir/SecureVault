import unittest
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
