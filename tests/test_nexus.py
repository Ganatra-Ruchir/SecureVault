import unittest
from nexus_checks import link_review,scam_review,parse_firewall,device_review
from nexus_desktop import workspace_command


class NexusTests(unittest.TestCase):
    def test_link_no_verdict_or_content_echo(self):
        self.assertEqual(link_review("https://example.invalid/private?secret=synthetic")["status"],"inconclusive")
        result=link_review("http://user:synthetic@example.invalid:8080")
        self.assertEqual(result["status"],"review")
        self.assertNotIn("synthetic",str(result))
        self.assertNotIn("example.invalid",str(result))
        self.assertEqual(link_review("file:///tmp/test")["status"],"invalid")
        self.assertEqual(link_review("https://example.invalid\\fake")["status"],"invalid")
        self.assertEqual(link_review("https://example.invalid:99999")["status"],"invalid")
        self.assertEqual(link_review("https://127.0.0.1")["status"],"review")
        self.assertEqual(link_review("https://xn--bcher-kva.invalid")["status"],"review")

    def test_warning_signs_and_workspace_allowlist(self):
        self.assertEqual(scam_review(["urgent","urgent"])["selected"],1)
        self.assertIn("not establish trust",scam_review([])["action"])
        with self.assertRaises(ValueError):
            scam_review(["invalid"])
        with self.assertRaises(ValueError):
            workspace_command("arbitrary")
        self.assertEqual(workspace_command("vault")[-2:],["--workspace","vault"])

    def test_firewall_validation_and_unknown(self):
        raw='[{"Name":"Domain","Enabled":true},{"Name":"Private","Enabled":false},{"Name":"Public","Enabled":true}]'
        profiles=parse_firewall(raw)
        self.assertFalse(profiles["Private"])
        with self.assertRaises(ValueError):
            parse_firewall('[{"Name":"Domain","Enabled":"true"}]')
        self.assertIsNone(device_review("linux")["firewall"])
        self.assertEqual(device_review("win32",lambda:profiles,lambda:{"status":"configured","seconds":60})["firewall"],profiles)
        def unavailable():
            raise PermissionError
        self.assertIsNone(device_review("win32",unavailable,lambda:{"status":"unknown","seconds":None})["firewall"])
