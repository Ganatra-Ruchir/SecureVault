import unittest
import sys
import tempfile
from pathlib import Path
from nexus_checks import next_actions,export_session,read_firewall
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
        raw='[{"Name":"Domain","Enabled":"True"},{"Name":"Private","Enabled":"False"},{"Name":"Public","Enabled":"True"}]'
        profiles=parse_firewall(raw)
        self.assertFalse(profiles["Private"])
        with self.assertRaises(ValueError):
            parse_firewall('[{"Name":"Domain","Enabled":"true"}]')
        self.assertIsNone(device_review("linux")["firewall"])
        self.assertEqual(device_review("win32",lambda:profiles,lambda:{"status":"configured","seconds":60})["firewall"],profiles)
        def unavailable():
            raise PermissionError
        self.assertIsNone(device_review("win32",unavailable,lambda:{"status":"unknown","seconds":None})["firewall"])

    def test_unknown_firewall_not_false_and_action_priority(self):
        raw='[{"Name":"Domain","Enabled":"True"},{"Name":"Private","Enabled":"NotConfigured"},{"Name":"Public","Enabled":"True"}]'
        profiles=parse_firewall(raw)
        self.assertIsNone(profiles["Private"])
        state={"firewall":profiles,"lock":{"status":"configured","seconds":60}}
        actions=next_actions(state,"review",2,0)
        self.assertEqual(actions[0][2],"scam")
        self.assertTrue(any("not verified" in row[1] for row in actions))
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"plan.txt"
            export_session(path,state,"review",2,0)
            text=path.read_text(encoding="utf8")
            self.assertNotIn("60",text)
            self.assertNotIn("Private",text)
            with self.assertRaises(FileExistsError):
                export_session(path,state)

    @unittest.skipUnless(sys.platform=="win32","actual Windows policy query")
    def test_windows_local_query_smoke(self):
        result=device_review()
        self.assertIn("status",result["lock"])
        if result["firewall"] is not None:
            self.assertEqual(set(result["firewall"]),{"Domain","Private","Public"})
