#!/usr/bin/env python3
import json, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import replay_acceptance as ra

class ReplayAcceptanceTest(unittest.TestCase):
    def session(self, verdict="COMPLETE", prov=True):
        d = Path(tempfile.mkdtemp())
        (d / "recording").mkdir()
        (d / "recording-verification.txt").write_text(verdict)
        if prov:
            (d / "capture-provenance-v1.json").write_text("{}")
        return d
    def test_ready(self):
        self.assertEqual(ra.judge(self.session())["verdict"], "ready")
    def test_not_complete_refused(self):
        self.assertEqual(ra.judge(self.session("NOT COMPLETE"))["verdict"], "refused")
    def test_missing_provenance_refused(self):
        self.assertEqual(ra.judge(self.session(prov=False))["verdict"], "refused")
    def test_missing_dir_refused(self):
        self.assertEqual(ra.judge(Path("/nonexistent-xyz"))["verdict"], "refused")
    def test_main_exit_codes(self):
        self.assertEqual(ra.main([str(self.session())]), 0)
        self.assertEqual(ra.main([str(self.session("NOT COMPLETE"))]), 1)

if __name__ == "__main__":
    unittest.main()
