import base64
import csv
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from tc29_artifacts import MARKER, recover


class TC29K8sLabTest(unittest.TestCase):
    def test_http_lab_and_artifact_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            output = base / "run"
            process = subprocess.run([sys.executable, str(ROOT / "scripts/run_tc29_k8s_lab.py"),
                                      str(output)], capture_output=True, text=True, timeout=30)
            self.assertEqual(process.returncode, 0, process.stderr)
            recover(process.stdout, base / "recovered")
            validation = json.loads((base / "recovered/validation.json").read_text())
            summary = json.loads((base / "recovered/result/summary.json").read_text())
            requests = json.loads((base / "recovered/http_requests.json").read_text())
            with (base / "recovered/result/summary.csv").open(newline="") as handle:
                csv_rows = list(csv.DictReader(handle))
            self.assertEqual(validation["passed"], 47)
            self.assertEqual(validation["failed"], 0)
            self.assertEqual(validation["runtime"], "local")
            self.assertEqual(summary["cases"], csv_rows)
            self.assertEqual(summary["summary"]["groups"], 13)
            self.assertEqual(next(row for row in summary["cases"] if row["case_id"] == "DB-07")
                             ["execution_status"], "inconclusive")
            self.assertEqual(next(row for row in requests if row["request_id"] ==
                                  "synthetic-partial-after-b")["status"], 200)

    def test_archive_rejects_missing_and_traversal(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "Expected one"):
                recover("no archive", Path(directory) / "missing")
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
                info = tarfile.TarInfo("../outside.txt")
                payload = b"unsafe"
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
            log = MARKER + base64.b64encode(buffer.getvalue()).decode()
            with self.assertRaisesRegex(ValueError, "Unexpected archive member"):
                recover(log, Path(directory) / "unsafe")


if __name__ == "__main__":
    unittest.main()
