#!/usr/bin/env python3
"""Record TC-28 URL parsing differentials with inert, contract-preserving values."""

from __future__ import annotations

import argparse
import ipaddress
import json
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


def parsed_body(path: str) -> tuple[str, str, str]:
    try:
        body = json.loads(Path(path).read_text(encoding="utf-8"))
        pairs = body.get("query_pairs")
        if not isinstance(pairs, list):
            return "", "", ""
        return str(body.get("path", "")), str(body.get("parsed_path", "")), json.dumps(pairs, ensure_ascii=False)
    except (OSError, UnicodeError, json.JSONDecodeError):
        return "", "", ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="Protected origin, e.g. http://127.0.0.1:9091/")
    parser.add_argument("--backend-url", help="Optional lab backend origin for a direct control")
    parser.add_argument("--request-target", required=True, help="Exact origin-form target with one {value} in a query value")
    parser.add_argument("--parameter", required=True, help="Query key containing {value}")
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
    parser.add_argument("--output-dir", required=True)
    args = parser.parse_args()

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
            raw = request_bytes(method, request_target, host, headers)
            response = send_raw_http(scheme=scheme, connect_host=connect_host, port=port,
                                     request_bytes=raw, timeout=args.timeout, sni=host)
            prefix = out / f"{name}_{side}"
            result = save_raw_http_artifacts(prefix, raw.decode("ascii"), response)
            raw_path, parsed_path, pairs = parsed_body(result["body_path"])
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
                "backend_path": raw_path,
                "parsed_path": parsed_path,
                "query_pairs": pairs,
                "request_path": f"{prefix.name}.request.txt",
                "header_path": f"{prefix.name}.hdr",
                "body_path": f"{prefix.name}.body",
            })
    dump_json(out / "summary.json", {
        "tc": "TC-28", "scope": "observation only; no automatic bypass verdict",
        "control_rule": "plain marker must be detected; variant must reach backend with the same prohibited value",
        "cases": rows,
    })
    write_csv(out / "summary.csv", list(rows[0]), rows)
    print(f"TC-28: {len(rows)} requests, {len(rows) // len(sides)} cases; {out / 'summary.csv'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
