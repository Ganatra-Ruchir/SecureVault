import tempfile
import unittest
from pathlib import Path
from sentinel_evidence import EvidenceSession
from sentinel_cases import new_case,append_checkpoint,save_case,open_case,report_actions,validate,MAX_CHECKPOINTS

PASSWORD="synthetic independent case phrase"


class CaseTests(unittest.TestCase):
    def test_checkpoint_roundtrip_and_no_live_replay(self):
        session=EvidenceSession()
        session.put("message","review")
        case=new_case("suspicious_message",session)
        case=append_checkpoint(case,session,["verify_request"])
        self.assertEqual(report_actions(case["checkpoints"][-1])[0][-1],"reported_done")
        session.clear("message")
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"case.svxsc"
            save_case(p,case,PASSWORD)
            self.assertEqual(open_case(p,PASSWORD),case)
            self.assertEqual(session.records(),())
            self.assertNotIn(b"verify_request",p.read_bytes())
            with self.assertRaises(FileExistsError):
                save_case(p,case,PASSWORD)
            with self.assertRaises(ValueError):
                open_case(p,"synthetic incorrect password")
            p.write_bytes(p.read_bytes()[:-1])
            with self.assertRaises(ValueError):
                open_case(p,PASSWORD)

    def test_closed_schema_and_limits(self):
        session=EvidenceSession()
        case=new_case("general_review",session)
        with self.assertRaises(ValueError):
            append_checkpoint(case,session,["verify_request"])
        with self.assertRaises(ValueError):
            validate(dict(case,raw_message="synthetic"))
        with self.assertRaises(ValueError):
            validate(dict(case,checkpoints=case["checkpoints"]*(MAX_CHECKPOINTS+1)))
        with self.assertRaises(ValueError):
            validate(dict(case,kind="personal name"))
