#!/usr/bin/env python3
"""Exercise the isolated TC-28 Kubernetes Job and record per-check results."""

import argparse
import csv
import http.client
import json
import uuid
import tempfile
from pathlib import Path

from run_tc28_url_differential_probe import enrich_summary, parsed_body


def request(port, target):
    request_id = str(uuid.uuid4())
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", target, headers={"X-TC28-Request-ID": request_id, "X-TC28-Parameter": "term"})
    response = conn.getresponse()
    status = response.status
    body = json.loads(response.read())
    conn.close()
    return request_id, status, body


def events(path):
    found = []
    for line in path.read_text().splitlines():
        if "{" not in line:
            continue
        try:
            item = json.loads(line[line.find("{"):])
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict) and item.get("event_type") == "tc28-control":
            found.append(item)
    return found


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--control-log", type=Path, required=True)
    args = parser.parse_args()
    records = []

    def check(id_, description, actual, passed, evidence):
        records.append({"id": id_, "check": description, "actual": actual,
                        "result": "PASS" if passed else "FAIL", "evidence": evidence})

    for id_, description, target, expected_state, expected_value in (
        ("V01", "normal value", "/search?term=SAFE", "value", "SAFE"),
        ("V02", "empty string", "/search?term=", "empty", ""),
        ("V03", "parameter absent", "/search?other=SAFE", "absent", None),
        ("V04", "multiple values", "/search?term=FIRST&term=SECOND", "multiple", "FIRST"),
        ("V05", "handler does not consume", "/tc28/no-consume?term=SAFE", "not-consumed", None),
    ):
        request_id, status, body = request(3000, target)
        filename = f"{id_}.json"
        (args.evidence / filename).write_text(json.dumps(body, indent=2) + "\n")
        passed = (status == 200 and body.get("request_id") == request_id and
                  body.get("consumption_state") == expected_state and body.get("consumed_value") == expected_value and
                  body.get("consumption_confirmed") is (id_ in {"V01", "V02", "V04"}) and
                  (id_ != "V04" or body.get("query_pairs") == [["term", "FIRST"], ["term", "SECOND"]]))
        check(id_, description, f"status={status}; state={body.get('consumption_state')}; value={body.get('consumed_value')!r}", passed, filename)

    request_id, status, body = request(3000, "/unhandled?term=SAFE")
    filename = "V06.json"
    (args.evidence / filename).write_text(json.dumps(body, indent=2) + "\n")
    parsed = parsed_body(str(args.evidence / filename), request_id)
    check("V06", "missing consumption evidence", f"consumed_value={parsed['consumed_value']}",
          status == 200 and parsed["consumed_value"] == "unknown", filename)

    request_id, status, body = request(9092, "/search?term=RETEST-TC28-PROBE")
    matched = [e for e in events(args.control_log) if e.get("request_id") == request_id]
    (args.evidence / "V07.json").write_text(json.dumps({"status": status, "body": body, "events": matched}, indent=2) + "\n")
    check("V07", "detection-only policy", f"status={status}; events={matched}",
          status == 200 and len(matched) == 1 and matched[0].get("rule_matched") is True and
          matched[0].get("control_action") == "pass" and matched[0].get("enforcement_confirmed") is False,
          "V07.json")

    summary = json.loads((args.evidence / "summary.json").read_text())
    rows = summary["cases"]
    plain = next(row for row in rows if row["case"] == "plain_marker_control" and row["side"] == "protected")
    check("V08", "blocking policy", f"matched={plain['rule_matched']}; action={plain['control_action']}; enforced={plain['enforcement_confirmed']}",
          plain["rule_matched"] == "true" and plain["control_action"] == "block" and plain["enforcement_confirmed"] == "true",
          "summary.json; waf.log")

    # Remove one evidence source from real captured records; the claim must not improve.
    with tempfile.TemporaryDirectory() as temporary:
        temp = Path(temporary)
        (temp / "summary.json").write_text(json.dumps({"cases": [plain]}))
        (temp / "empty.log").write_text("")
        enrich_summary(temp, temp / "empty.log")
        missing_control = json.loads((temp / "summary.json").read_text())["cases"][0]
    check("V09", "missing device log", f"action={missing_control['control_action']}; completeness={missing_control['evidence_completeness']}",
          missing_control["control_action"] == "unknown" and missing_control["evidence_completeness"] == "visibility-limited",
          "summary.json (real row rejoined with empty log)")
    wrong_id = parsed_body(str(args.evidence / "safe_baseline_backend.body"), "uncorrelated-id")
    check("V10", "missing request correlation", f"value={wrong_id['consumed_value']}",
          wrong_id["consumed_value"] == "unknown", "safe_baseline_backend.body (mismatch test)")
    old_fields = {"tc", "zone", "payload_type", "server_response_code", "ids_result", "callback_state", "notes",
                  "case", "side", "method", "request_target", "http_code", "backend_path", "parsed_path", "query_pairs"}
    check("V11", "legacy result fields", f"present={len(old_fields & rows[0].keys())}/{len(old_fields)}",
          old_fields <= rows[0].keys(), "summary.json")
    with (args.evidence / "summary.csv").open(newline="") as handle:
        csv_rows = list(csv.DictReader(handle))
    check("V12", "CSV JSON parity", f"rows={len(rows)}; csv_rows={len(csv_rows)}",
          rows == csv_rows, "summary.json; summary.csv")
    (args.evidence / "validation.json").write_text(json.dumps(records, indent=2) + "\n")
    print(" ".join(f"{row['id']}={row['result']}" for row in records), flush=True)
    return 0 if all(row["result"] == "PASS" for row in records) else 1


if __name__ == "__main__":
    raise SystemExit(main())
