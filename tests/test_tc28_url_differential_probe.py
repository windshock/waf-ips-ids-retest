import sys
import json
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from common import compute_tc_readiness
from run_tc28_url_differential_probe import CONTROL_RULE, cases, checked_ascii, endpoint, request_bytes, parsed_body, enrich_summary


class TC28CasesTest(unittest.TestCase):
    def setUp(self):
        self.variants = dict((name, target) for name, _, target in cases(
            "/search?term={value}", "term", "SAFE", "RETEST-TC28-PROBE", False, False, "GET"
        ))

    def test_default_cases_and_decoding(self):
        self.assertEqual(len(self.variants), 11)
        marker = "RETEST-TC28-PROBE"
        self.assertEqual(unquote(self.variants["percent_marker_upper"].split("=", 1)[1]), marker)
        self.assertEqual(unquote(self.variants["percent_marker_lower"].split("=", 1)[1]), marker)
        self.assertNotEqual(unquote(self.variants["double_percent_marker"].split("=", 1)[1]), marker)

    def test_duplicate_order_is_preserved(self):
        first = parse_qsl(urlsplit(self.variants["duplicate_safe_first"]).query)
        second = parse_qsl(urlsplit(self.variants["duplicate_marker_first"]).query)
        self.assertEqual(first, [("term", "SAFE"), ("term", "RETEST-TC28-PROBE")])
        self.assertEqual(second, list(reversed(first)))

    def test_path_and_method_are_opt_in(self):
        variants = cases("/search?term={value}", "term", "SAFE", "PROBE", True, True, "GET")
        by_name = {name: (method, target) for name, method, target in variants}
        self.assertEqual(len(variants), 15)
        self.assertEqual(by_name["path_dot"], ("GET", "/./search?term=SAFE"))
        self.assertEqual(by_name["path_parent"], ("GET", "/__tc28__/../search?term=SAFE"))
        self.assertEqual(by_name["method_switch"], ("POST", "/search?term=SAFE"))

    def test_remote_requires_opt_in(self):
        with self.assertRaisesRegex(ValueError, "allow-remote"):
            endpoint("http://example.com/", False)
        self.assertEqual(endpoint("http://127.0.0.1:9091/", False), ("http", "127.0.0.1", 9091))

    def test_raw_request_keeps_target(self):
        raw = request_bytes("POST", "/search?term=SAFE%26x%3D1", "lab.local", ["Cookie: synthetic=1"])
        self.assertIn(b"POST /search?term=SAFE%26x%3D1 HTTP/1.1\r\n", raw)
        self.assertIn(b"Cookie: synthetic=1\r\nContent-Length: 0\r\n", raw)

    def test_control_characters_rejected(self):
        with self.assertRaisesRegex(ValueError, "control characters"):
            checked_ascii("Cookie: x\r\nHost: wrong", "header")

    def test_readiness_requires_contract_when_selected(self):
        profile = {"tc_scope": {"core": ["TC-28"]}}
        self.assertEqual(compute_tc_readiness(profile, {})["TC-28"]["status"], "blocked")
        profile["tc28_contract"] = {"url": "http://127.0.0.1:9091/", "request_target": "/search?term={value}", "parameter": "term"}
        self.assertEqual(compute_tc_readiness(profile, {})["TC-28"]["status"], "ready")
        profile["tc28_contract"]["parameter"] = "other"
        self.assertEqual(compute_tc_readiness(profile, {})["TC-28"]["status"], "blocked")

    def test_consumption_is_not_inferred_from_query_pairs(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "body.json"
            path.write_text(json.dumps({"query_pairs": [["term", "PROBE"]]}))
            row = parsed_body(str(path), "id-1")
            self.assertEqual(row["query_pairs"], '[["term", "PROBE"]]')
            self.assertEqual(row["consumed_value"], "unknown")
            self.assertEqual(row["consumption_confirmed"], "unknown")

    def test_explicit_absent_empty_and_multiple(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "body.json"
            for state, value in (("absent", None), ("empty", ""), ("multiple", "FIRST"), ("not-consumed", None)):
                path.write_text(json.dumps({"request_id": "id-1", "evidence_source": "tc28-handler",
                                            "consumption_state": state, "consumed_value": value,
                                            "consumption_confirmed": state != "not-consumed"}))
                row = parsed_body(str(path), "id-1")
                self.assertEqual(row["consumption_state"], state)
                self.assertEqual(row["consumed_value"], "null" if value is None else value)

    def test_uncorrelated_backend_evidence_is_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "body.json"
            path.write_text(json.dumps({"request_id": "other", "evidence_source": "tc28-handler", "consumed_value": "PROBE"}))
            self.assertEqual(parsed_body(str(path), "id-1")["consumed_value"], "unknown")

    def test_control_log_join_and_csv_json_agree(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            rows = [{"request_id": "id-1", "side": "protected", "consumption_confirmed": "true",
                     "rule_matched": "unknown", "control_action": "unknown", "enforcement_confirmed": "unknown",
                     "evidence_completeness": "visibility-limited", "control_evidence_source": "unknown"}]
            (base / "summary.json").write_text(json.dumps({"control_rule": CONTROL_RULE, "cases": rows}))
            log = base / "waf.log"
            log.write_text('[REQ] /search?term=SAFE\n12:00:00 {"event_type":"tc28-control","request_id":"id-1",'
                           '"rule_matched":true,"control_action":"pass","enforcement_confirmed":false}\n')
            enrich_summary(base, log)
            joined = json.loads((base / "summary.json").read_text())["cases"][0]
            import csv
            with (base / "summary.csv").open(newline="") as handle:
                csv_row = next(csv.DictReader(handle))
            self.assertEqual(joined, csv_row)
            self.assertEqual(joined["rule_matched"], "true")
            self.assertEqual(joined["control_action"], "pass")
            self.assertEqual(joined["enforcement_confirmed"], "false")

    def test_missing_or_duplicate_control_event_limits_visibility(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            row = {"request_id": "id-1", "side": "protected", "consumption_confirmed": "true",
                   "rule_matched": "true", "control_action": "block", "enforcement_confirmed": "true",
                   "evidence_completeness": "complete"}
            (base / "summary.json").write_text(json.dumps({"cases": [row]}))
            log = base / "waf.log"
            event = '{"event_type":"tc28-control","request_id":"id-1","control_action":"block"}\n'
            for content in ("", event * 2):
                log.write_text(content)
                enrich_summary(base, log)
                joined = json.loads((base / "summary.json").read_text())["cases"][0]
                self.assertEqual(joined["evidence_completeness"], "visibility-limited")
                self.assertNotEqual(joined.get("control_action"), "block")

    def test_document_uses_shared_rule_text(self):
        doc = (Path(__file__).resolve().parents[1] / "references/tc28_url_differentials.md").read_text()
        self.assertIn(CONTROL_RULE, doc)


if __name__ == "__main__":
    unittest.main()
