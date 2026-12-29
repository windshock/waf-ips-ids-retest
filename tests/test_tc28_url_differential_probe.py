import sys
import unittest
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from common import compute_tc_readiness
from run_tc28_url_differential_probe import cases, checked_ascii, endpoint, request_bytes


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


if __name__ == "__main__":
    unittest.main()
