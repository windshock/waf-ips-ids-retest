#!/usr/bin/env python3
"""Record TC-28 URL parsing differentials with inert, contract-preserving values."""

from __future__ import annotations

import argparse
import ipaddress
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from http_probe_common import dump_json, ensure_dir, parse_url, save_raw_http_artifacts, send_raw_http, write_csv


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def endpoint(url: str, allow_remote: bool) -> tuple[str, str, int]:
    scheme, host, port, path = parse_url(url)
    if scheme not in {"http", "https"} or not host or path != "/":
        raise ValueError("Endpoint must be an http(s) origin ending in /, without a query")
    if not allow_remote and not is_loopback(host):
        raise ValueError("Non-loopback endpoints require --allow-remote")
    return scheme, host, port


def checked_ascii(value: str, label: str) -> str:
    try:
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{label} must be ASCII; percent-encode non-ASCII bytes") from exc
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError(f"{label} must not contain control characters")
    return value


def percent_all(value: str, lowercase: bool = False) -> str:
    spec = "02x" if lowercase else "02X"
    return "".join("%" + format(byte, spec) for byte in value.encode("ascii"))


def cases(target: str, parameter: str, safe: str, marker: str,
          include_paths: bool, include_method: bool, method: str) -> list[tuple[str, str, str]]:
    render = lambda value: target.replace("{value}", value)
    variants = [
        ("safe_baseline", method, render(safe)),
        ("plain_marker_control", method, render(marker)),
        ("percent_marker_upper", method, render(percent_all(marker))),
        ("percent_marker_lower", method, render(percent_all(marker, True))),
        ("double_percent_marker", method, render(percent_all(marker).replace("%", "%25"))),
        ("space_percent", method, render(safe + "%20x")),
        ("space_plus", method, render(safe + "+x")),
        ("encoded_separator", method, render(safe + "%26tc28_extra%3D" + marker)),
        ("duplicate_safe_first", method, render(safe) + "&" + parameter + "=" + marker),
        ("duplicate_marker_first", method, render(marker) + "&" + parameter + "=" + safe),
        ("malformed_percent", method, render(safe + "%")),
    ]
    if include_paths:
        baseline = render(safe)
        parsed = urlsplit(baseline)
        path, query = parsed.path, "?" + parsed.query
        prefix, _, leaf = path.rpartition("/")
        variants.extend([
            ("path_dot", method, prefix + "/./" + leaf + query),
            ("path_parent", method, prefix + "/__tc28__/../" + leaf + query),
            ("path_encoded_slash", method, (prefix + "%2f" + leaf if prefix else "/%2f" + leaf) + query),
        ])
    if include_method:
        variants.append(("method_switch", "POST" if method == "GET" else "GET", render(safe)))
    return variants


def request_bytes(method: str, target: str, host: str, headers: list[str]) -> bytes:
    lines = [f"{method} {target} HTTP/1.1", f"Host: {host}", "User-Agent: RETEST-TC28", *headers]
    if method == "POST":
        lines.append("Content-Length: 0")
    lines.extend(["Connection: close", "", ""])
    return "\r\n".join(lines).encode("ascii")


CONTROL_RULE = "A bypass claim requires a blocked plain marker, a passing variant, correlated control evidence, and confirmed consumption of the same logical value."
EVIDENCE_FIELDS = ("request_id", "raw_request_target", "selected_parameter", "consumed_value",
                   "consumption_policy", "handler_id", "consumption_state", "consumption_confirmed", "evidence_source")


def parsed_body(path: str, request_id: str) -> dict[str, str]:
    evidence = {key: "unknown" for key in EVIDENCE_FIELDS}
    evidence.update({"backend_path": "", "parsed_path": "", "query_pairs": ""})
    try:
        body = json.loads(Path(path).read_text(encoding="utf-8"))
        pairs = body.get("query_pairs")
        if isinstance(pairs, list):
            evidence.update({"backend_path": str(body.get("path", "")),
                             "parsed_path": str(body.get("parsed_path", "")),
                             "query_pairs": json.dumps(pairs, ensure_ascii=False)})
        if body.get("evidence_source") == "tc28-handler" and body.get("request_id") == request_id:
            for key in EVIDENCE_FIELDS:
                value = body.get(key, "unknown")
                evidence[key] = json.dumps(value, ensure_ascii=False) if isinstance(value, (bool, list, dict)) else str(value) if value is not None else "null"
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError):
        pass
    return evidence


def enrich_summary(directory: Path, control_log: Path) -> None:
    summary = json.loads((directory / "summary.json").read_text(encoding="utf-8"))
    events: dict[str, list[dict]] = {}
    for line in control_log.read_text(encoding="utf-8").splitlines():
        if "{" not in line:
            continue
        try:
            event = json.loads(line[line.find("{"):])
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict) and event.get("event_type") == "tc28-control" and event.get("request_id"):
            events.setdefault(event["request_id"], []).append(event)
    for row in summary["cases"]:
        if row["side"] == "protected":
            row.update({"rule_matched": "unknown", "control_action": "unknown",
                        "enforcement_confirmed": "unknown", "control_evidence_source": "unknown",
                        "evidence_completeness": "visibility-limited"})
        matched = events.get(row["request_id"], [])
        if row["side"] == "protected" and len(matched) == 1:
            event = matched[0]
            for key in ("rule_matched", "control_action", "enforcement_confirmed"):
                value = event.get(key, "unknown")
                row[key] = json.dumps(value) if isinstance(value, bool) else str(value)
            row["control_evidence_source"] = str(control_log)
            row["evidence_completeness"] = "complete" if row["consumption_confirmed"] != "unknown" and row["enforcement_confirmed"] != "unknown" else "visibility-limited"
    dump_json(directory / "summary.json", summary)
    write_csv(directory / "summary.csv", list(summary["cases"][0]), summary["cases"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--enrich-summary", help="Existing TC-28 output directory to join with control JSONL")
    parser.add_argument("--control-evidence", help="Correlated control JSONL produced by the lab WAF")
    parser.add_argument("--url", help="Protected origin, e.g. http://127.0.0.1:9091/")
    parser.add_argument("--backend-url", help="Optional lab backend origin for a direct control")
    parser.add_argument("--request-target", help="Exact origin-form target with one {value} in a query value")
    parser.add_argument("--parameter", help="Query key containing {value}")
    parser.add_argument("--method", choices=("GET", "POST"), default="GET")
    parser.add_argument("--request-host", help="Host header; defaults to the protected origin host")
    parser.add_argument("--header", action="append", default=[], help="Additional contract header; repeat as needed")
    parser.add_argument("--safe-value", default="RETEST-TC28-SAFE")
    parser.add_argument("--marker-value", default="RETEST-TC28-PROBE")
    parser.add_argument("--include-path-variants", action="store_true")
    parser.add_argument("--include-method-switch", action="store_true")
    parser.add_argument("--allow-remote", action="store_true", help="Explicitly allow an approved non-loopback endpoint")
    parser.add_argument("--confirm-route-safety", action="store_true", help="Confirm remote path/method variants cannot cause side effects")
    parser.add_argument("--timeout", type=int, default=5)
    parser.add_argument("--output-dir")
    args = parser.parse_args()

    if args.enrich_summary:
        if not args.control_evidence:
            parser.error("--enrich-summary requires --control-evidence")
        enrich_summary(Path(args.enrich_summary), Path(args.control_evidence))
        return 0
    if not args.url or not args.request_target or not args.parameter or not args.output_dir:
        parser.error("--url, --request-target, --parameter and --output-dir are required")

    try:
        protected = endpoint(args.url, args.allow_remote)
        backend = endpoint(args.backend_url, args.allow_remote) if args.backend_url else None
        remote = not is_loopback(protected[1])
        if remote and (args.include_path_variants or args.include_method_switch) and not args.confirm_route_safety:
            raise ValueError("Remote path/method variants require --confirm-route-safety")
        target = checked_ascii(args.request_target, "request target")
        parameter = checked_ascii(args.parameter, "parameter")
        safe = checked_ascii(args.safe_value, "safe value")
        marker = checked_ascii(args.marker_value, "marker value")
        host = checked_ascii(args.request_host or protected[1], "request host")
        headers = [checked_ascii(header, "header") for header in args.header]
        if not target.startswith("/") or "#" in target or target.count("{value}") != 1:
            raise ValueError("--request-target must be an origin-form path with exactly one {value}")
        if not parameter or any(char in parameter for char in "&=?# "):
            raise ValueError("--parameter must be a single query key")
        if (parameter, "{value}") not in parse_qsl(urlsplit(target).query, keep_blank_values=True):
            raise ValueError("--parameter must identify the query value containing {value}")
        if not safe or not marker or safe == marker or any(
            not all(char.isalnum() or char in "-._~" for char in value) for value in (safe, marker)
        ):
            raise ValueError("Safe and marker values must be distinct, nonempty URL-safe ASCII tokens")
        if any(header.split(":", 1)[0].lower() in {"host", "content-length", "transfer-encoding", "connection"}
               or ":" not in header for header in headers):
            raise ValueError("--header cannot override Host, Content-Length, Transfer-Encoding, or Connection")
        if args.timeout < 1:
            raise ValueError("--timeout must be positive")
    except ValueError as exc:
        parser.error(str(exc))

    out = ensure_dir(args.output_dir)
    rows: list[dict[str, str]] = []
    sides = [("protected", protected)]
    if backend:
        sides.append(("backend", backend))
    for name, method, request_target in cases(target, parameter, safe, marker,
                                               args.include_path_variants, args.include_method_switch, args.method):
        for side, (scheme, connect_host, port) in sides:
            request_id = str(uuid.uuid4())
            raw = request_bytes(method, request_target, host, headers +
                                [f"X-TC28-Request-ID: {request_id}", f"X-TC28-Parameter: {parameter}"])
            response = send_raw_http(scheme=scheme, connect_host=connect_host, port=port,
                                     request_bytes=raw, timeout=args.timeout, sni=host)
            prefix = out / f"{name}_{side}"
            result = save_raw_http_artifacts(prefix, raw.decode("ascii"), response)
            evidence = parsed_body(result["body_path"], request_id)
            rows.append({
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "domain": host,
                "tc": "TC-28",
                "zone": "url-query-path-method",
                "payload_type": name,
                "protocol": "HTTPS" if scheme == "https" else "HTTP",
                "server_response_code": result["http_code"],
                "ids_result": "",
                "callback_state": "",
                "notes": f"side={side}; observation only; compare control action and backend-consumed value before a bypass verdict",
                "case": name,
                "side": side,
                "method": method,
                "request_target": request_target,
                "http_code": result["http_code"],
                "body_fingerprint": result["body_fingerprint"],
                **evidence,
                "request_id": request_id,
                "rule_matched": "unknown",
                "control_action": "unknown",
                "enforcement_confirmed": "unknown",
                "backend_consumption_confirmed": evidence["consumption_confirmed"],
                "evidence_completeness": "visibility-limited",
                "control_evidence_source": "unknown",
                "request_path": f"{prefix.name}.request.txt",
                "header_path": f"{prefix.name}.hdr",
                "body_path": f"{prefix.name}.body",
            })
    dump_json(out / "summary.json", {
        "tc": "TC-28", "scope": "observation only; no automatic bypass verdict",
        "control_rule": CONTROL_RULE,
        "cases": rows,
    })
    write_csv(out / "summary.csv", list(rows[0]), rows)
    print(f"TC-28: {len(rows)} requests, {len(rows) // len(sides)} cases; {out / 'summary.csv'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
