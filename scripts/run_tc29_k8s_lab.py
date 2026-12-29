#!/usr/bin/env python3
"""Run a synthetic dynamic-blocking HTTP lab inside an isolated Kubernetes Job."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from tc29_artifacts import emit


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Lab:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.events: list[dict] = []
        self.blocks = {"sensor-a": set(), "sensor-b": set()}
        self.contract = {
            "run_id": "synthetic-tc29-k8s", "policy_scope": "pod-loopback-http",
            "policy_version": "synthetic-v1", "expected_devices": list(self.blocks),
            "clock_uncertainty_ms": 0,
            "observation_end": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(),
        }

    def record(self, stage: str, case_id: str, subject: str, source: str, **extra) -> None:
        with self.lock:
            event = {
                "event_id": f"lab-event-{len(self.events) + 1}",
                "run_id": self.contract["run_id"], "case_id": case_id,
                "subject_key": subject, "cycle_id": "1",
                "policy_scope": self.contract["policy_scope"],
                "policy_version": self.contract["policy_version"],
                "stage": stage, "timestamp": now(), "evidence_source": source,
                **extra,
            }
            self.events.append(event)


def start_server(handler: type[BaseHTTPRequestHandler]) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def run(output_dir: Path) -> None:
    lab = Lab()

    class OriginHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            started = time.monotonic()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"synthetic-origin-ok")
            lab.record("T7", self.headers["X-Case"], self.headers["X-Subject"],
                       "origin-log", request_id=self.headers["X-Request-Id"],
                       origin_seen=True, device_id=self.headers["X-Device-Id"],
                       connection_state="new", http_status=200,
                       response_ms=max(1, int((time.monotonic() - started) * 1000)))

        def log_message(self, *_args) -> None:
            pass

    origin = start_server(OriginHandler)

    def proxy_handler(device: str) -> type[BaseHTTPRequestHandler]:
        class ProxyHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                case_id = self.headers["X-Case"]
                subject = self.headers["X-Subject"]
                request_id = self.headers["X-Request-Id"]
                if subject in lab.blocks[device]:
                    lab.record("T8", case_id, subject, "device-log",
                               request_id=request_id, device_id=device,
                               control_action="block")
                    self.send_response(403)
                    self.end_headers()
                    self.wfile.write(b"synthetic-device-block")
                    return
                if self.headers.get("X-Lab-Trigger") == "yes":
                    lab.record("T1", case_id, subject, "detector-log", rule_matched=True)
                    lab.record("T2", case_id, subject, "detector-log", threshold_met=True)
                headers = {key: self.headers[key] for key in
                           ("X-Case", "X-Subject", "X-Request-Id")}
                headers["X-Device-Id"] = device
                with urllib.request.urlopen(urllib.request.Request(
                        f"http://127.0.0.1:{origin.server_port}/check", headers=headers),
                        timeout=5) as response:
                    body = response.read()
                    self.send_response(response.status)
                    self.end_headers()
                    self.wfile.write(body)

            def log_message(self, *_args) -> None:
                pass

        return ProxyHandler

    proxies = {device: start_server(proxy_handler(device)) for device in lab.blocks}
    requests: list[dict] = []

    def request(device: str, case_id: str, subject: str, name: str,
                trigger: bool = False) -> int:
        headers = {"X-Case": case_id, "X-Subject": subject,
                   "X-Request-Id": f"{subject}-{name}"}
        if trigger:
            headers["X-Lab-Trigger"] = "yes"
        probe = urllib.request.Request(
            f"http://127.0.0.1:{proxies[device].server_port}/check", headers=headers)
        try:
            with urllib.request.urlopen(probe, timeout=5) as response:
                status, body = response.status, response.read().decode()
        except urllib.error.HTTPError as error:
            status, body = error.code, error.read().decode()
        requests.append({"device": device, "case_id": case_id, "subject_key": subject,
                         "request_id": headers["X-Request-Id"], "status": status, "body": body})
        return status

    def distribute(case_id: str, subjects: list[str], job: str,
                   devices: tuple[str, ...] = ("sensor-a", "sensor-b")) -> None:
        for subject in subjects:
            lab.record("T3", case_id, subject, "automation-log", job_id=job,
                       stage_state="submitted", submission_mode="batch" if len(subjects) > 1 else "individual")
            lab.record("T4", case_id, subject, "manager-log", job_id=job,
                       stage_state="accepted")
            lab.record("T5", case_id, subject, "distribution-log", job_id=job,
                       stage_state="started")
            for device in devices:
                lab.blocks[device].add(subject)
                lab.record("T6", case_id, subject, "device-state", job_id=job,
                           device_id=device, application_state="applied")

    checks: list[dict] = []

    def check(name: str, actual: object, expected: object) -> None:
        checks.append({"check": name, "actual": actual, "expected": expected,
                       "result": "PASS" if actual == expected else "FAIL"})

    try:
        subject = "synthetic-normal"
        check("normal trigger reaches origin", request("sensor-a", "DB-01", subject, "trigger", True), 200)
        check("before application reaches origin", request("sensor-a", "DB-01", subject, "before"), 200)
        distribute("DB-01", [subject], "job-normal")
        for device in lab.blocks:
            check(f"normal {device} blocked", request(device, "DB-01", subject, f"after-{device}"), 403)

        subject = "synthetic-partial"
        check("partial trigger reaches origin", request("sensor-a", "DB-07", subject, "trigger", True), 200)
        distribute("DB-07", [subject], "job-partial", ("sensor-a",))
        check("partial sensor-a blocked", request("sensor-a", "DB-07", subject, "after-a"), 403)
        check("partial sensor-b still reaches origin", request("sensor-b", "DB-07", subject, "after-b"), 200)

        subjects = [f"synthetic-batch-{index:02d}" for index in range(10)]
        for subject in subjects:
            check(f"batch {subject} trigger", request("sensor-a", "DB-05", subject, "trigger", True), 200)
        distribute("DB-05", subjects, "job-batch")
        for subject in subjects:
            for device in lab.blocks:
                check(f"batch {subject} {device} blocked",
                      request(device, "DB-05", subject, f"after-{device}"), 403)

        for index in range(3):
            check(f"unaffected control {index}", request("sensor-a", "DB-10",
                  "synthetic-control", f"control-{index}"), 200)
    finally:
        for server in (*proxies.values(), origin):
            server.shutdown()
            server.server_close()

    output_dir.mkdir(parents=True, exist_ok=False)
    lab.contract["observation_end"] = (datetime.now(timezone.utc) + timedelta(seconds=1)).isoformat()
    (output_dir / "contract.json").write_text(json.dumps(lab.contract, indent=2) + "\n")
    (output_dir / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in lab.events))
    (output_dir / "http_requests.json").write_text(json.dumps(requests, indent=2) + "\n")
    subprocess.run([sys.executable, str(Path(__file__).with_name("analyze_tc29_enforcement.py")),
                    "--contract", str(output_dir / "contract.json"),
                    "--events", str(output_dir / "events.jsonl"),
                    "--output-dir", str(output_dir / "result")], check=True)
    summary = json.loads((output_dir / "result/summary.json").read_text())
    rows = {row["case_id"]: row for row in summary["cases"] if row["case_id"] != "DB-05"}
    check("normal evidence complete", rows["DB-01"]["execution_status"], "pass")
    check("partial evidence inconclusive", rows["DB-07"]["execution_status"], "inconclusive")
    check("partial missing device", rows["DB-07"]["missing_devices"], "sensor-b")
    check("batch has one job", summary["summary"]["distinct_jobs"], 3)
    check("batch has ten complete subjects", sum(row["execution_status"] == "pass"
          for row in summary["cases"] if row["case_id"] == "DB-05"), 10)
    check("unaffected control has no enforcement claim",
          rows["DB-10"]["enforcement_confirmed"], "not-applicable")
    check("thirteen groups, twelve complete", [summary["summary"][key]
          for key in ("groups", "complete_groups")], [13, 12])
    validation = {"lab": "synthetic pod-loopback HTTP model, not a vendor device",
                  "runtime": "kubernetes" if os.environ.get("KUBERNETES_SERVICE_HOST") else "local",
                  "pod_name": os.environ.get("POD_NAME", ""),
                  "checks": checks, "passed": sum(c["result"] == "PASS" for c in checks),
                  "failed": sum(c["result"] == "FAIL" for c in checks)}
    (output_dir / "validation.json").write_text(json.dumps(validation, indent=2) + "\n")
    print(json.dumps({"passed": validation["passed"], "failed": validation["failed"],
                      "groups": summary["summary"]["groups"]}))
    if validation["failed"]:
        raise RuntimeError("synthetic Kubernetes lab validation failed")
    emit(output_dir)


if __name__ == "__main__":
    run(Path(sys.argv[1]))
