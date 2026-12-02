import tempfile
import unittest
from pathlib import Path
from readiness import checklist,plan_text,export_plan,SCENARIOS


class ReadinessTests(unittest.TestCase):
    def test_all_scenarios_and_progress(self):
        for name in SCENARIOS:
            result=checklist(name)
            self.assertEqual(result["total"],6)
            self.assertEqual(result["completed"],0)
            self.assertEqual(result["next"],result["steps"][0])
            ids=[row["id"] for row in result["steps"]]
            self.assertEqual(len(set(ids)),6)
            self.assertIsNone(checklist(name,ids)["next"])
            self.assertEqual(checklist(name,[ids[0],ids[0]])["completed"],1)

    def test_unknown_inputs(self):
        for args in (("unknown",[]),("phone",["backup"]),("prepare",[{}])):
            with self.assertRaises(ValueError):
                checklist(*args)

    def test_export_is_generic_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"plan.txt"
            export_plan(path,"phone")
            self.assertEqual(path.read_text(encoding="utf8"),plan_text("phone"))
            self.assertEqual(path.read_text().count("[ ]"),6)
            with self.assertRaises(FileExistsError):
                export_plan(path,"account")
