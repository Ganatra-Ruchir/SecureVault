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

    def test_india_audit_regressions_not_independent_benchmark(self):
        scams = [
            "Dear customer your SBI account will be blocked today. Update PAN: sbi-kyc-update.in/verify",
            "India Post: your parcel is on hold due to incomplete address. Pay Rs 25 redelivery fee at indiapost-redeliver.com",
            "Aapka bijli connection aaj raat 9:30 baje kaat diya jayega. Turant is number par call karein 9876500000",
            "Congratulations! You are selected for part time job. Earn 5000 daily from home. WhatsApp wa.me/919876500000",
            "This is CBI. Your Aadhaar is linked to a money laundering case. Join video call now and do not disconnect or tell family.",
            "आपका KYC अपडेट नहीं हुआ है, आज आपका खाता बंद कर दिया जाएगा। लिंक पर क्लिक करें",
            "Hi Mom I lost my phone this is my new number. Please send 15000 urgently on GPay to 9876500000",
            "You have received Rs 4,999 cashback. Enter UPI PIN to receive the amount in your account",
            "Your HDFC netbanking is on hold. Reactivate: https://hdfcbank.secure-login.co/reactivate",
        ]
        genuine = [
            "482913 is your OTP for HDFC Bank NetBanking login. Do not share it with anyone. -HDFCBK",
            "Your payment of Rs 499 to Netflix via UPI was successful. Ref 4021.",
            "Amazon: your order has shipped. Track at https://amzn.in/d/abc123",
            "Unusual activity: new login to your Google Account from Windows. If this was you, no action needed.",
        ]
        for message in scams:
            with self.subTest(message=message):
                self.assertEqual(review_message(message)["status"], "review")
        for message in genuine:
            with self.subTest(message=message):
                self.assertEqual(review_message(message)["status"], "inconclusive")

    def test_bare_domain_context_and_privacy(self):
        for message in (
            "hdfcbank.secure-login.co/reactivate",
            "https://hdfcbank.com.evil.example",
            "sbi-kyc-update.in/verify",
            "example.invalid/file.apk",
            "Please send your o\u200btp",
            "તમારું ખાતું બંધ કરવામાં આવશે લિંક પર ક્લિક કરો",
        ):
            with self.subTest(message=message):
                self.assertEqual(review_message(message)["status"], "review")
                self.assertNotIn(message, str(review_message(message)))
        for message in (
            "https://www.hdfcbank.com/",
            "Contact me at person@example.invalid",
            "Your OTP is 987654. Never share your OTP.",
            "https://उदाहरण.भारत",
            "Please call when you arrive",
        ):
            with self.subTest(message=message):
                self.assertEqual(review_message(message)["status"], "inconclusive")
