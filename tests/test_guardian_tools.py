import unittest
from guardian_tools import (inspect_upi, inspect_sender, call_coach,
                            recovery_blast_radius, PaymentRiskWindow, incident_steps)


class GuardianTests(unittest.TestCase):
    def test_upi_direction_and_amount(self):
        result = inspect_upi("upi://pay?pa=merchant%40example&am=25.50&cu=INR")
        self.assertEqual((result["direction"], result["amount"], result["verified"]), ("send", "25.50", False))
        self.assertIsNone(inspect_upi("upi://pay?pa=merchant@example")["amount"])
        for uri in ("upi://collect?pa=merchant@example", "upi://pay?pa=a@b&pa=c@d",
                    "upi://pay?pa=a@b&am=-2", "upi://pay?pa=a@b&am=1e3",
                    "upi://pay?pa=a@b&am=0", "upi://pay?pa=a@b&am=1.234",
                    "upi://pay?pa=a@b&cu=USD", "upi://pay?pa=%GG",
                    "upi://pay?pa=a@b&pn=%0a", "https://example.invalid", "upi://pay?pa=a@b#x"):
            with self.subTest(uri=uri), self.assertRaises(ValueError):
                inspect_upi(uri)

    def test_sender_and_call(self):
        self.assertEqual(inspect_sender("AB-ABCDEF-T")["category"], "transactional")
        self.assertFalse(inspect_sender("AB-ABCDEF-T")["verified"])
        self.assertEqual(inspect_sender("9876500000")["format"], "mobile-number")
        self.assertEqual(call_coach(["otp", "remote"])["status"], "review")
        self.assertEqual(len(call_coach(["otp", "otp"])["actions"]), 1)
        self.assertEqual(call_coach([])["status"], "inconclusive")
        with self.assertRaises(ValueError):
            call_coach(["invalid"])

    def test_and_or_recovery_paths(self):
        graph = {"mail": [["sim"], ["backup", "pin"]],
                 "bank": [["mail", "pin"]],
                 "shop": [["mail"]],
                 "cycle-a": [["cycle-b"]], "cycle-b": [["cycle-a"]]}
        self.assertEqual(recovery_blast_radius(graph, ["sim"])["affected"], ["mail", "shop"])
        self.assertEqual(recovery_blast_radius(graph, ["sim", "pin"])["affected"], ["bank", "mail", "shop"])
        self.assertEqual(recovery_blast_radius(graph, ["backup"])["affected"], [])
        self.assertEqual(recovery_blast_radius(graph, ["backup", "pin"])["waves"], [["mail"], ["bank", "shop"]])
        with self.assertRaises(ValueError):
            recovery_blast_radius({"bank": [[]]}, [])

    def test_payment_window_and_response(self):
        window = PaymentRiskWindow()
        window.add(100, "message", True)
        window.add(101, "call", False)
        self.assertEqual(window.check_payment(1900)["reasons"], ["message"])
        self.assertFalse(window.check_payment(1901)["pause"])
        window.check_payment(86501)
        self.assertEqual(len(window.events), 0)
        with self.assertRaises(ValueError):
            window.check_payment(1)
        self.assertIn("1930", " ".join(incident_steps("payment")))
        with self.assertRaises(ValueError):
            incident_steps("unknown")
