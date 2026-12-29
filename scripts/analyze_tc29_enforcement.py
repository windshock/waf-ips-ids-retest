#!/usr/bin/env python3
"""Analyze synthetic or anonymized TC-29 event exports without network access."""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import math
from collections import defaultdict
from datetime import datetime
from pathlib import Path


STAGES = ("T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8")
CASES = {f"DB-{number:02d}" for number in range(1, 11)}
BASE_FIELDS = ("timestamp", "domain", "tc", "zone", "payload_type", "protocol",
               "server_response_code", "ids_result", "callback_state", "notes")
RESULT_FIELDS = ("run_id", "case_id", "subject_key", "cycle_id", "policy_scope",
                 "policy_version", "submission_mode", "execution_status", "security_interpretation",
                 "rule_matched", "control_action", "enforcement_confirmed",
                 "evidence_completeness", "expected_devices", "applied_devices",
                 "blocked_devices", "missing_devices", "origin_after_apply_new",
                 "origin_after_apply_existing", "t2_to_t3_ms", "t3_to_t4_ms",
                 "t4_to_t5_ms", "t5_to_t6_all_ms", "t2_to_t6_all_ms",
                 "t2_to_first_block_ms", "t2_to_all_block_ms",
                 "enforcement_window_lower_ms", "enforcement_window_upper_ms", "clock_uncertainty_ms",
                 "control_request_count", "control_error_count", "control_p95_ms",
                 "timeline_path")


def timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"Timestamp needs an explicit timezone: {value}")
    return parsed


def load_contract(path: Path) -> dict:
    contract = json.loads(path.read_text(encoding="utf-8"))
    required = ("run_id", "policy_scope", "policy_version", "expected_devices", "observation_end")
    if not isinstance(contract, dict) or any(not contract.get(key) for key in required):
        raise ValueError(f"Contract requires {', '.join(required)}")
    devices = contract["expected_devices"]
    if not isinstance(devices, list) or not devices or any(not isinstance(d, str) or not d for d in devices):
        raise ValueError("expected_devices must be a nonempty string list")
    if len(devices) != len(set(devices)):
        raise ValueError("expected_devices contains duplicates")
    timestamp(contract["observation_end"])
    uncertainty = contract.get("clock_uncertainty_ms", 0)
    if not isinstance(uncertainty, (int, float)) or uncertainty < 0:
        raise ValueError("clock_uncertainty_ms must be nonnegative")
    return contract


def load_events(path: Path, contract: dict) -> list[dict]:
    events = []
    seen = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
            if not isinstance(event, dict):
                raise ValueError("event must be an object")
            for key in ("event_id", "case_id", "subject_key", "cycle_id", "stage", "timestamp", "evidence_source"):
                if not isinstance(event.get(key), str) or not event[key]:
                    raise ValueError(f"missing {key}")
            if event["case_id"] not in CASES or event["stage"] not in STAGES:
                raise ValueError("unknown case_id or stage")
            try:
                ipaddress.ip_address(event["subject_key"])
            except ValueError:
                pass
            else:
                raise ValueError("subject_key must be anonymized, not a literal IP")
            if event.get("run_id") != contract["run_id"] or event.get("policy_scope") != contract["policy_scope"] or event.get("policy_version") != contract["policy_version"]:
                raise ValueError("run/policy mismatch")
            event["_time"] = timestamp(event["timestamp"])
            if event["_time"] > timestamp(contract["observation_end"]):
                raise ValueError("event after observation_end")
            stage = event["stage"]
            if stage in {"T3", "T4", "T5", "T6"} and not event.get("job_id"):
                raise ValueError("T3-T6 require job_id")
            if stage == "T2" and event.get("threshold_met") is not True:
                raise ValueError("T2 requires threshold_met=true")
            if stage in {"T1", "T2"} and event["evidence_source"] != "detector-log":
                raise ValueError("T1-T2 require detector-log evidence")
            if stage == "T1" and event.get("rule_matched") is not True:
                raise ValueError("T1 requires rule_matched=true")
            expected_state = {"T3": "submitted", "T4": "accepted", "T5": "started"}.get(stage)
            if expected_state and event.get("stage_state") != expected_state:
                raise ValueError(f"{stage} requires stage_state={expected_state}")
            if stage == "T6" and (event.get("application_state") != "applied" or not event.get("device_id") or event["evidence_source"] != "device-state"):
                raise ValueError("T6 requires device-state applied evidence")
            if stage == "T7" and (event.get("origin_seen") is not True or not event.get("request_id") or event["evidence_source"] != "origin-log"):
                raise ValueError("T7 requires request-correlated origin evidence")
            if event["case_id"] == "DB-10" and stage == "T7" and (
                not isinstance(event.get("response_ms"), (int, float)) or event["response_ms"] < 0 or
                not isinstance(event.get("http_status"), int)
            ):
                raise ValueError("DB-10 origin evidence requires response_ms and http_status")
            if stage == "T8" and (event.get("control_action") != "block" or not event.get("device_id") or not event.get("request_id") or event["evidence_source"] != "device-log"):
                raise ValueError("T8 requires request-correlated device block evidence")
            if stage in {"T6", "T8"} and event["device_id"] not in contract["expected_devices"]:
                raise ValueError("unlisted device_id")
            if event["event_id"] in seen:
                if seen[event["event_id"]] != line:
                    raise ValueError("conflicting duplicate event_id")
                continue
            seen[event["event_id"]] = line
            events.append(event)
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            raise ValueError(f"{path}:{number}: {exc}") from exc
    return events


def elapsed_ms(start: dict | None, end: dict | None, uncertainty: float) -> str:
    if start is None or end is None:
        return "unknown"
    delta = (end["_time"] - start["_time"]).total_seconds() * 1000
    if delta < 0 or delta <= 2 * uncertainty:
        return "unknown"
    return str(int(round(delta)))


def summarize_group(group: list[dict], contract: dict) -> tuple[dict[str, str], dict]:
    by_stage = {stage: sorted((e for e in group if e["stage"] == stage), key=lambda e: e["_time"]) for stage in STAGES}
    first = {stage: values[0] if values else None for stage, values in by_stage.items()}
    devices = contract["expected_devices"]
    applied = {device: next((e for e in by_stage["T6"] if e["device_id"] == device), None) for device in devices}
    blocked = {device: next((e for e in by_stage["T8"] if e["device_id"] == device), None) for device in devices}
    jobs = {e["job_id"] for e in group if e["stage"] in {"T3", "T4", "T5", "T6"}}
    uncertainty = contract.get("clock_uncertainty_ms", 0)
    issues = []
    if len(jobs) > 1:
        issues.append("multiple-jobs-in-cycle")
    for earlier, later in (("T1", "T2"), ("T2", "T3"), ("T3", "T4"), ("T4", "T5")):
        if first[earlier] and first[later] and first[later]["_time"] < first[earlier]["_time"]:
            issues.append(f"{later}-before-{earlier}")
    if first["T5"] and any(e and e["_time"] < first["T5"]["_time"] for e in applied.values()):
        issues.append("device-before-distribution")
    if first["T2"] and any(e and e["_time"] < first["T2"]["_time"] for e in blocked.values()):
        issues.append("block-before-threshold")
    if any(blocked[device] and applied[device] and
           blocked[device]["_time"] < applied[device]["_time"] for device in devices):
        issues.append("block-before-device-application")

    latest_apply = max((e for e in applied.values() if e), key=lambda e: e["_time"], default=None)
    earliest_block = min((e for e in blocked.values() if e), key=lambda e: e["_time"], default=None)
    latest_block = max((e for e in blocked.values() if e), key=lambda e: e["_time"], default=None)
    comparable_origins = [e for e in by_stage["T7"] if earliest_block and
                          e.get("device_id") == earliest_block["device_id"] and
                          e.get("connection_state") == "new" and
                          e["_time"] < earliest_block["_time"]]
    last_comparable_origin = max(comparable_origins, key=lambda e: e["_time"], default=None)
    new_after = existing_after = 0
    for event in by_stage["T7"]:
        device = applied.get(event.get("device_id"))
        if device and event["_time"] >= device["_time"]:
            if event.get("connection_state") == "new":
                new_after += 1
            elif event.get("connection_state") == "existing":
                existing_after += 1

    is_control = group[0]["case_id"] == "DB-10"
    if is_control and any(by_stage[stage] for stage in STAGES if stage != "T7"):
        issues.append("control-has-enforcement-stage")
    all_applied = all(applied.values())
    all_blocked = all(blocked.values())
    complete = bool((len(by_stage["T7"]) >= 2 and not issues) if is_control else
                    (first["T1"] and first["T2"] and first["T3"] and first["T4"] and first["T5"] and all_applied and all_blocked and not issues))
    sample = group[0]
    row = {key: "" for key in BASE_FIELDS}
    row.update({
        "timestamp": first["T2"]["timestamp"] if first["T2"] else sample["timestamp"],
        "tc": "TC-29", "zone": "dynamic-ip-enforcement", "payload_type": sample["case_id"],
        "notes": "offline evidence only; HTTP status and registration do not prove enforcement",
        "run_id": contract["run_id"], "case_id": sample["case_id"], "subject_key": sample["subject_key"],
        "cycle_id": sample["cycle_id"], "policy_scope": contract["policy_scope"],
        "policy_version": contract["policy_version"],
        "submission_mode": next((e["submission_mode"] for e in group
                                 if e.get("submission_mode")), "unknown"),
        "execution_status": "pass" if complete else "inconclusive",
        "security_interpretation": "detected" if by_stage["T1"] else "visibility-limited",
        "rule_matched": "not-applicable" if is_control else "true" if by_stage["T1"] else "unknown",
        "control_action": "not-applicable" if is_control else "block" if earliest_block else "unknown",
        "enforcement_confirmed": "not-applicable" if is_control else "true" if earliest_block else "unknown",
        "evidence_completeness": "complete" if complete else "visibility-limited",
        "expected_devices": "not-applicable" if is_control else str(len(devices)),
        "applied_devices": "not-applicable" if is_control else str(sum(bool(e) for e in applied.values())),
        "blocked_devices": "not-applicable" if is_control else str(sum(bool(e) for e in blocked.values())),
        "missing_devices": "" if is_control else ";".join(d for d in devices if not applied[d] or not blocked[d]),
        "origin_after_apply_new": str(new_after), "origin_after_apply_existing": str(existing_after),
        "t2_to_t3_ms": elapsed_ms(first["T2"], first["T3"], uncertainty),
        "t3_to_t4_ms": elapsed_ms(first["T3"], first["T4"], uncertainty),
        "t4_to_t5_ms": elapsed_ms(first["T4"], first["T5"], uncertainty),
        "t5_to_t6_all_ms": elapsed_ms(first["T5"], latest_apply if all_applied else None, uncertainty),
        "t2_to_t6_all_ms": elapsed_ms(first["T2"], latest_apply if all_applied else None, uncertainty),
        "t2_to_first_block_ms": elapsed_ms(first["T2"], earliest_block, uncertainty),
        "t2_to_all_block_ms": elapsed_ms(first["T2"], latest_block if all_blocked else None, uncertainty),
        "enforcement_window_lower_ms": elapsed_ms(first["T2"], last_comparable_origin, uncertainty),
        "enforcement_window_upper_ms": elapsed_ms(first["T2"], earliest_block if last_comparable_origin else None, uncertainty),
        "clock_uncertainty_ms": str(uncertainty), "timeline_path": "timeline.json",
        "control_request_count": str(len(by_stage["T7"])) if is_control else "not-applicable",
        "control_error_count": str(sum(e["http_status"] >= 400 for e in by_stage["T7"])) if is_control else "not-applicable",
        "control_p95_ms": percentile([int(e["response_ms"]) for e in by_stage["T7"]], .95) if is_control else "not-applicable",
    })
    if issues:
        for key in ("t2_to_t3_ms", "t3_to_t4_ms", "t4_to_t5_ms", "t5_to_t6_all_ms", "t2_to_t6_all_ms", "t2_to_first_block_ms", "t2_to_all_block_ms", "enforcement_window_lower_ms", "enforcement_window_upper_ms"):
            row[key] = "unknown"
    timeline = {"case_id": sample["case_id"], "subject_key": sample["subject_key"],
                "cycle_id": sample["cycle_id"], "issues": issues,
                "stages": {stage: [{"event_id": e["event_id"], "timestamp": e["timestamp"],
                                     "device_id": e.get("device_id"), "job_id": e.get("job_id"),
                                     "request_id": e.get("request_id"), "evidence_source": e["evidence_source"]}
                                    for e in values] for stage, values in by_stage.items()}}
    return row, timeline


def percentile(values: list[int], percent: float) -> str:
    if not values:
        return "unknown"
    ordered = sorted(values)
    return str(ordered[max(0, math.ceil(len(ordered) * percent) - 1)])


def analyze(contract: dict, events: list[dict]) -> dict:
    grouped = defaultdict(list)
    for event in events:
        grouped[(event["case_id"], event["subject_key"], event["cycle_id"])].append(event)
    results = [summarize_group(grouped[key], contract) for key in sorted(grouped)]
    rows = [item[0] for item in results]
    complete = [int(row["t2_to_all_block_ms"]) for row in rows if row["execution_status"] == "pass" and row["t2_to_all_block_ms"] != "unknown"]
    distinct_jobs = {event["job_id"] for event in events if event["stage"] in {"T3", "T4", "T5", "T6"}}
    return {"tc": "TC-29", "scope": "offline export only; no automatic policy change or traffic generation",
            "observation_end": contract["observation_end"],
            "summary": {"groups": len(rows), "distinct_jobs": len(distinct_jobs),
                        "complete_groups": sum(row["execution_status"] == "pass" for row in rows),
                        "incomplete_groups": sum(row["execution_status"] != "pass" for row in rows),
                        "measured_all_block_groups": len(complete), "p50_ms": percentile(complete, .50),
                        "p95_ms": percentile(complete, .95), "p99_ms": percentile(complete, .99),
                        "max_ms": str(max(complete)) if complete else "unknown"},
            "cases": rows, "timelines": [item[1] for item in results]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--contract", type=Path, required=True)
    parser.add_argument("--events", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    contract = load_contract(args.contract)
    result = analyze(contract, load_events(args.events, contract))
    args.output_dir.mkdir(parents=True, exist_ok=False)
    (args.output_dir / "summary.json").write_text(json.dumps({key: value for key, value in result.items() if key != "timelines"}, indent=2) + "\n", encoding="utf-8")
    (args.output_dir / "timeline.json").write_text(json.dumps(result["timelines"], indent=2) + "\n", encoding="utf-8")
    with (args.output_dir / "summary.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=BASE_FIELDS + RESULT_FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(result["cases"])
    print(f"TC-29: {result['summary']['groups']} groups, {result['summary']['complete_groups']} complete; {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
