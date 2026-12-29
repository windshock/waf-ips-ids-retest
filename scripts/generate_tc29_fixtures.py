#!/usr/bin/env python3
"""Generate deterministic, synthetic TC-29 offline event fixtures."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path


SIZES = (1, 10, 50, 100, 200, 500)
SCENARIOS = ("normal", "aggregate-wait", "queue-stall", "partial-device",
             "existing-session", "missing-action", "clock-skew", "duplicate",
             "batch", "individual", "unaffected-control")


def make_fixture(count: int = 1, scenario: str = "normal", cycles: int = 1) -> tuple[dict, list[dict]]:
    if count not in SIZES or scenario not in SCENARIOS or cycles not in (1, 2):
        raise ValueError("Unsupported synthetic fixture options")
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    contract = {"run_id": "synthetic-tc29", "policy_scope": "web-lab",
                "policy_version": "synthetic-v1", "expected_devices": ["sensor-a", "sensor-b"],
                "clock_uncertainty_ms": 0, "observation_end": (start + timedelta(hours=24)).isoformat()}
    events: list[dict] = []
    for index in range(count):
        for cycle in range(1, cycles + 1):
            base = start + timedelta(seconds=index * 30 + (cycle - 1) * count * 30)
            subject = f"synthetic-client-{index + 1:03d}"
            job = f"batch-{cycle}" if scenario == "batch" else f"job-{index + 1:03d}-{cycle}"

            def add(stage: str, seconds: int, source: str, **extra) -> None:
                case_id = {"aggregate-wait": "DB-04", "queue-stall": "DB-09", "partial-device": "DB-07",
                           "existing-session": "DB-06", "missing-action": "DB-08", "clock-skew": "DB-03",
                           "duplicate": "DB-08", "batch": "DB-05", "individual": "DB-05",
                           "unaffected-control": "DB-10"}.get(scenario, "DB-02" if count > 1 else "DB-01")
                event = {"event_id": f"{subject}-{cycle}-{stage}-{len(events)}",
                         "run_id": contract["run_id"], "case_id": case_id,
                         "subject_key": subject, "cycle_id": str(cycle),
                         "policy_scope": contract["policy_scope"],
                         "policy_version": contract["policy_version"],
                         "stage": stage, "timestamp": (base + timedelta(seconds=seconds)).isoformat(),
                         "evidence_source": source, **extra}
                if scenario in {"batch", "individual"}:
                    event["submission_mode"] = scenario
                events.append(event)

            if scenario == "unaffected-control":
                for offset, latency in ((0, 28), (10, 31), (20, 29)):
                    add("T7", offset, "origin-log", request_id=f"{subject}-{cycle}-control-{offset}",
                        origin_seen=True, device_id="sensor-a", connection_state="new",
                        response_ms=latency, http_status=200)
                continue
            add("T1", 0, "detector-log", rule_matched=True)
            add("T2", 1, "detector-log", threshold_met=True)
            add("T3", 2, "automation-log", job_id=job, stage_state="submitted")
            receipt_second = 1 if scenario == "clock-skew" else 3
            add("T4", receipt_second, "manager-log", job_id=job, stage_state="accepted")
            if scenario == "queue-stall":
                continue
            delay = 600 if scenario == "aggregate-wait" else 0
            add("T5", 4 + delay, "distribution-log", job_id=job, stage_state="started")
            devices = contract["expected_devices"][:1] if scenario == "partial-device" else contract["expected_devices"]
            add("T7", 5 + delay, "origin-log", request_id=f"{subject}-{cycle}-allowed",
                origin_seen=True, device_id="sensor-a", connection_state="new")
            for device_index, device in enumerate(devices):
                add("T6", 6 + delay + device_index, "device-state", job_id=job,
                    device_id=device, application_state="applied")
                if scenario == "existing-session" and device_index == 0:
                    add("T7", 7 + delay, "origin-log", request_id=f"{subject}-{cycle}-existing",
                        origin_seen=True, device_id=device, connection_state="existing")
                if scenario != "missing-action":
                    add("T8", 9 + delay + device_index, "device-log", request_id=f"{subject}-{cycle}-{device}-blocked",
                        device_id=device, control_action="block", connection_state="new")
            if scenario == "duplicate":
                events.append(dict(events[-1]))
    return contract, events


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, choices=SIZES, default=1)
    parser.add_argument("--scenario", choices=SCENARIOS, default="normal")
    parser.add_argument("--cycles", type=int, choices=(1, 2), default=1)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    contract, events = make_fixture(args.count, args.scenario, args.cycles)
    args.output_dir.mkdir(parents=True, exist_ok=False)
    (args.output_dir / "contract.json").write_text(json.dumps(contract, indent=2) + "\n", encoding="utf-8")
    (args.output_dir / "events.jsonl").write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    print(f"Synthetic TC-29 fixture: {args.count} subjects, {args.cycles} cycle(s), {args.scenario}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
