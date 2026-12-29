import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from analyze_tc29_enforcement import analyze, load_contract, load_events
from generate_tc29_fixtures import make_fixture


class TC29AnalysisTest(unittest.TestCase):
    def run_case(self, scenario="normal", count=1, cycles=1):
        contract, events = make_fixture(count, scenario, cycles)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text("".join(json.dumps(e) + "\n" for e in events))
            return analyze(contract, load_events(path, contract))

    def test_normal_has_distinct_stage_and_enforcement_times(self):
        result = self.run_case()
        row = result["cases"][0]
        self.assertEqual(row["execution_status"], "pass")
        self.assertEqual(row["t2_to_all_block_ms"], "9000")
        self.assertEqual(row["enforcement_window_lower_ms"], "4000")
        self.assertEqual(row["enforcement_window_upper_ms"], "8000")
        self.assertEqual(row["blocked_devices"], "2")
        self.assertEqual(row["origin_after_apply_new"], "0")

    def test_aggregate_wait_is_not_device_apply_time(self):
        row = self.run_case("aggregate-wait")["cases"][0]
        self.assertEqual(row["t4_to_t5_ms"], "601000")
        self.assertEqual(row["t5_to_t6_all_ms"], "3000")

    def test_missing_data_never_becomes_zero_or_success(self):
        for scenario in ("queue-stall", "missing-action"):
            row = self.run_case(scenario)["cases"][0]
            self.assertEqual(row["execution_status"], "inconclusive")
            self.assertEqual(row["enforcement_confirmed"], "unknown")
            self.assertEqual(row["t2_to_all_block_ms"], "unknown")

    def test_partial_device_does_not_claim_full_enforcement(self):
        row = self.run_case("partial-device")["cases"][0]
        self.assertEqual(row["execution_status"], "inconclusive")
        self.assertEqual(row["enforcement_confirmed"], "true")
        self.assertEqual(row["missing_devices"], "sensor-b")
        self.assertEqual(row["t2_to_all_block_ms"], "unknown")

    def test_existing_session_is_separate_from_new_connection(self):
        row = self.run_case("existing-session")["cases"][0]
        self.assertEqual(row["origin_after_apply_existing"], "1")
        self.assertEqual(row["origin_after_apply_new"], "0")

    def test_clock_skew_downgrades_timing(self):
        result = self.run_case("clock-skew")
        row = result["cases"][0]
        self.assertEqual(row["execution_status"], "inconclusive")
        self.assertEqual(row["t2_to_all_block_ms"], "unknown")
        self.assertIn("T4-before-T3", result["timelines"][0]["issues"])

    def test_block_before_device_application_is_inconclusive(self):
        contract, events = make_fixture()
        block = next(e for e in events if e["stage"] == "T8" and e["device_id"] == "sensor-a")
        block["timestamp"] = "2026-01-01T00:00:05+00:00"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text("".join(json.dumps(e) + "\n" for e in events))
            result = analyze(contract, load_events(path, contract))
        self.assertEqual(result["cases"][0]["execution_status"], "inconclusive")
        self.assertEqual(result["cases"][0]["t2_to_all_block_ms"], "unknown")
        self.assertIn("block-before-device-application", result["timelines"][0]["issues"])

    def test_duplicate_event_id_is_deduplicated(self):
        contract, events = make_fixture(1, "duplicate")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text("".join(json.dumps(e) + "\n" for e in events))
            self.assertEqual(len(load_events(path, contract)), len(events) - 1)
            events[-1]["timestamp"] = "2026-01-01T09:00:00+00:00"
            path.write_text("".join(json.dumps(e) + "\n" for e in events))
            with self.assertRaisesRegex(ValueError, "conflicting duplicate"):
                load_events(path, contract)

    def test_raw_ip_and_unverified_block_are_rejected(self):
        contract, events = make_fixture()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            events[0]["subject_key"] = "192.0.2.10"
            path.write_text("".join(json.dumps(e) + "\n" for e in events))
            with self.assertRaisesRegex(ValueError, "anonymized"):
                load_events(path, contract)
            events[0]["subject_key"] = "synthetic-client-001"
            action = next(e for e in events if e["stage"] == "T8")
            action["control_action"] = "permit"
            path.write_text("".join(json.dumps(e) + "\n" for e in events))
            with self.assertRaisesRegex(ValueError, "device block evidence"):
                load_events(path, contract)

    def test_size_and_second_cycle_do_not_merge_subjects(self):
        for count in (1, 10, 50, 100, 200, 500):
            result = self.run_case(count=count, cycles=2)
            self.assertEqual(result["summary"]["groups"], count * 2)
            self.assertEqual(result["summary"]["complete_groups"], count * 2)

    def test_batch_jobs_are_counted_separately_from_ip_count(self):
        batch = self.run_case("batch", count=10)
        individual = self.run_case("individual", count=10)
        self.assertEqual(batch["summary"]["distinct_jobs"], 1)
        self.assertEqual(individual["summary"]["distinct_jobs"], 10)
        self.assertEqual(batch["cases"][0]["submission_mode"], "batch")
        self.assertEqual(individual["cases"][0]["submission_mode"], "individual")

    def test_unaffected_control_has_no_enforcement_claim(self):
        row = self.run_case("unaffected-control")["cases"][0]
        self.assertEqual(row["case_id"], "DB-10")
        self.assertEqual(row["execution_status"], "pass")
        self.assertEqual(row["control_request_count"], "3")
        self.assertEqual(row["control_p95_ms"], "31")
        self.assertEqual(row["enforcement_confirmed"], "not-applicable")

    def test_cli_csv_json_and_timeline(self):
        contract, events = make_fixture()
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "contract.json").write_text(json.dumps(contract))
            (base / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
            result = subprocess.run([sys.executable, str(ROOT / "scripts/analyze_tc29_enforcement.py"),
                                     "--contract", str(base / "contract.json"),
                                     "--events", str(base / "events.jsonl"),
                                     "--output-dir", str(base / "out")], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads((base / "out/summary.json").read_text())
            timeline = json.loads((base / "out/timeline.json").read_text())
            with (base / "out/summary.csv").open(newline="") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(summary["cases"], rows)
            self.assertEqual(timeline[0]["stages"]["T8"][0]["evidence_source"], "device-log")

    def test_contract_needs_timezone_and_devices(self):
        contract, _ = make_fixture()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "contract.json"
            contract["observation_end"] = "2026-01-02T00:00:00"
            path.write_text(json.dumps(contract))
            with self.assertRaisesRegex(ValueError, "explicit timezone"):
                load_contract(path)


if __name__ == "__main__":
    unittest.main()
