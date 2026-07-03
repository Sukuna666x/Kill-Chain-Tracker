import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import kill_chain_tracker as kct


class TestStateManagement(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mktemp(suffix=".json")

    def tearDown(self):
        if os.path.exists(self.tmp):
            os.unlink(self.tmp)

    def test_new_state_has_all_phases(self):
        state = kct.new_state()
        for phase in kct.PHASES:
            self.assertIn(phase, state["phases"])
            self.assertEqual(state["phases"][phase]["red"], [])
            self.assertEqual(state["phases"][phase]["blue"], [])

    def test_save_and_load_roundtrip(self):
        state = kct.new_state()
        state["target"] = "raspberry-pi"
        kct.save_state(state, self.tmp)
        loaded = kct.load_state(self.tmp)
        self.assertEqual(loaded["target"], "raspberry-pi")
        self.assertIn("phases", loaded)

    def test_load_missing_file_returns_new_state(self):
        state = kct.load_state("/nonexistent/path/incident.json")
        self.assertIn("phases", state)
        self.assertIn("recon", state["phases"])


class TestInit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mktemp(suffix=".json")

    def tearDown(self):
        if os.path.exists(self.tmp):
            os.unlink(self.tmp)

    def _args(self, target=None):
        class A:
            pass
        a = A()
        a.target = target
        return a

    def test_init_sets_target(self):
        state = kct.new_state()
        kct.cmd_init(self._args("test-pi"), state, self.tmp)
        loaded = kct.load_state(self.tmp)
        self.assertEqual(loaded["target"], "test-pi")

    def test_init_default_target(self):
        state = kct.new_state()
        kct.cmd_init(self._args(None), state, self.tmp)
        loaded = kct.load_state(self.tmp)
        self.assertEqual(loaded["target"], "unknown")


class TestAdd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mktemp(suffix=".json")
        self.state = kct.new_state()

    def tearDown(self):
        if os.path.exists(self.tmp):
            os.unlink(self.tmp)

    def _args(self, phase, note, red=False, blue=False, severity="medium"):
        class A:
            pass
        a = A()
        a.phase = phase
        a.note = note
        a.red = red
        a.blue = blue
        a.severity = severity
        return a

    def test_add_red_finding(self):
        kct.cmd_add(self._args("recon", "nmap scan", red=True), self.state, self.tmp)
        self.assertEqual(len(self.state["phases"]["recon"]["red"]), 1)
        self.assertEqual(self.state["phases"]["recon"]["red"][0]["note"], "nmap scan")

    def test_add_blue_finding(self):
        kct.cmd_add(self._args("recon", "no alert", blue=True), self.state, self.tmp)
        self.assertEqual(len(self.state["phases"]["recon"]["blue"]), 1)

    def test_add_persists_to_file(self):
        kct.cmd_add(self._args("c2", "beacon detected", blue=True), self.state, self.tmp)
        loaded = kct.load_state(self.tmp)
        self.assertEqual(len(loaded["phases"]["c2"]["blue"]), 1)

    def test_add_severity_stored(self):
        kct.cmd_add(self._args("exploit", "CVE-2024-1234", red=True, severity="critical"), self.state, self.tmp)
        self.assertEqual(self.state["phases"]["exploit"]["red"][0]["severity"], "critical")

    def test_add_invalid_phase_exits(self):
        with self.assertRaises(SystemExit):
            kct.cmd_add(self._args("invalid", "test", red=True), self.state, self.tmp)

    def test_add_no_team_exits(self):
        with self.assertRaises(SystemExit):
            kct.cmd_add(self._args("recon", "test", red=False, blue=False), self.state, self.tmp)

    def test_add_multiple_findings_accumulate(self):
        kct.cmd_add(self._args("recon", "nmap scan", red=True), self.state, self.tmp)
        kct.cmd_add(self._args("recon", "whois lookup", red=True), self.state, self.tmp)
        self.assertEqual(len(self.state["phases"]["recon"]["red"]), 2)

    def test_add_timestamp_present(self):
        kct.cmd_add(self._args("recon", "nmap scan", red=True), self.state, self.tmp)
        entry = self.state["phases"]["recon"]["red"][0]
        self.assertIn("ts", entry)
        self.assertTrue(entry["ts"].startswith("20"))


class TestSyncMerge(unittest.TestCase):
    """Tests the merge logic used in cmd_sync without needing real SCP."""

    def _merge(self, local_state, remote_state):
        merged = 0
        for phase_key in kct.PHASES:
            for team in ("red", "blue"):
                remote_entries = remote_state["phases"].get(phase_key, {}).get(team, [])
                local_notes = {e["note"] for e in local_state["phases"][phase_key][team]}
                for entry in remote_entries:
                    if entry["note"] not in local_notes:
                        local_state["phases"][phase_key][team].append(entry)
                        merged += 1
        return merged

    def test_merge_adds_new_entries(self):
        local = kct.new_state()
        remote = kct.new_state()
        remote["phases"]["recon"]["blue"].append({"ts": "t1", "note": "alert fired", "severity": "high"})

        merged = self._merge(local, remote)
        self.assertEqual(merged, 1)
        self.assertEqual(len(local["phases"]["recon"]["blue"]), 1)

    def test_merge_deduplicates_by_note(self):
        local = kct.new_state()
        local["phases"]["recon"]["blue"].append({"ts": "t1", "note": "existing", "severity": "low"})

        remote = kct.new_state()
        remote["phases"]["recon"]["blue"].append({"ts": "t1", "note": "existing", "severity": "low"})
        remote["phases"]["recon"]["blue"].append({"ts": "t2", "note": "new finding", "severity": "medium"})

        merged = self._merge(local, remote)
        self.assertEqual(merged, 1)
        self.assertEqual(len(local["phases"]["recon"]["blue"]), 2)

    def test_merge_both_teams(self):
        local = kct.new_state()
        remote = kct.new_state()
        remote["phases"]["exploit"]["red"].append({"ts": "t1", "note": "ssh brute", "severity": "high"})
        remote["phases"]["exploit"]["blue"].append({"ts": "t2", "note": "fail2ban blocked", "severity": "medium"})

        merged = self._merge(local, remote)
        self.assertEqual(merged, 2)

    def test_merge_empty_remote(self):
        local = kct.new_state()
        local["phases"]["recon"]["red"].append({"ts": "t1", "note": "nmap", "severity": "low"})
        remote = kct.new_state()

        merged = self._merge(local, remote)
        self.assertEqual(merged, 0)
        self.assertEqual(len(local["phases"]["recon"]["red"]), 1)


class TestReport(unittest.TestCase):
    def setUp(self):
        self.tmp_state = tempfile.mktemp(suffix=".json")
        self.tmp_report = tempfile.mktemp(suffix=".md")
        self.state = kct.new_state()
        self.state["target"] = "raspberry-pi"

    def tearDown(self):
        for f in [self.tmp_state, self.tmp_report]:
            if os.path.exists(f):
                os.unlink(f)

    def _report_args(self, output=None, print_stdout=False):
        class A:
            pass
        a = A()
        a.output = output or self.tmp_report
        a.print_stdout = print_stdout
        return a

    def _read_report(self):
        with open(self.tmp_report) as f:
            return f.read()

    def test_report_creates_file(self):
        kct.cmd_report(self._report_args(), self.state, self.tmp_state)
        self.assertTrue(os.path.exists(self.tmp_report))

    def test_report_contains_target(self):
        kct.cmd_report(self._report_args(), self.state, self.tmp_state)
        self.assertIn("raspberry-pi", self._read_report())

    def test_report_has_four_sections(self):
        kct.cmd_report(self._report_args(), self.state, self.tmp_state)
        content = self._read_report()
        self.assertIn("## Summary", content)
        self.assertIn("## Detailed Findings", content)
        self.assertIn("## Risk Assessment", content)
        self.assertIn("## Follow-up Checklist", content)

    def test_report_flags_detection_gap(self):
        self.state["phases"]["recon"]["red"].append({"ts": "t1", "note": "nmap scan", "severity": "low"})
        kct.cmd_report(self._report_args(), self.state, self.tmp_state)
        self.assertIn("DETECTION GAP", self._read_report())

    def test_report_no_gap_when_covered(self):
        self.state["phases"]["recon"]["red"].append({"ts": "t1", "note": "nmap scan", "severity": "low"})
        self.state["phases"]["recon"]["blue"].append({"ts": "t2", "note": "firewall alert", "severity": "medium"})
        kct.cmd_report(self._report_args(), self.state, self.tmp_state)
        content = self._read_report()
        self.assertNotIn("DETECTION GAP", content)

    def test_report_checklist_for_gap(self):
        self.state["phases"]["exploit"]["red"].append({"ts": "t1", "note": "CVE attempt", "severity": "critical"})
        kct.cmd_report(self._report_args(), self.state, self.tmp_state)
        self.assertIn("- [ ] Implement detection coverage for **Exploitation**", self._read_report())

    def test_report_summary_counts(self):
        self.state["phases"]["recon"]["red"].append({"ts": "t1", "note": "nmap", "severity": "low"})
        self.state["phases"]["recon"]["blue"].append({"ts": "t2", "note": "alert", "severity": "medium"})
        self.state["phases"]["c2"]["red"].append({"ts": "t3", "note": "beacon", "severity": "high"})
        kct.cmd_report(self._report_args(), self.state, self.tmp_state)
        content = self._read_report()
        self.assertIn("| Red Team Findings | 2 |", content)
        self.assertIn("| Blue Team Detections | 1 |", content)
        self.assertIn("| Detection Gaps | **1** |", content)


if __name__ == "__main__":
    unittest.main()
