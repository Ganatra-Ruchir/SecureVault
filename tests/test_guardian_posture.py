import unittest
from types import SimpleNamespace
from unittest.mock import patch
from guardian_posture import observe,priorities
class PostureTests(unittest.TestCase):
    def test_observed_and_unknown(self):
        self.assertEqual(observe("tpm_ready",platform="linux")["status"],"unsupported")
        with patch("guardian_posture.powershell",return_value="synthetic-powershell"):
            self.assertEqual(observe("tpm_ready",runner=lambda *a,**k:SimpleNamespace(stdout="true"),platform="win32"),{"status":"observed","value":True})
            self.assertEqual(observe("tpm_ready",runner=lambda *a,**k:SimpleNamespace(stdout="null"),platform="win32"),{"status":"unknown","value":None})
        self.assertEqual(priorities({"system_volume_encryption":{"status":"unknown","value":None}}),[])
        self.assertEqual(len(priorities({"system_volume_encryption":{"status":"observed","value":False}})),1)
