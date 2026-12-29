#!/usr/bin/env python3
"""Compare observed URL-query variants on the local Coraza echo lab."""

from __future__ import annotations

import argparse
import base64
import io
import ipaddress
import json
import tarfile
from pathlib import Path

from http_probe_common import dump_json, ensure_dir, parse_url, save_raw_http_artifacts, send_raw_http, write_csv


def local_endpoint(url: str) -> tuple[str, int]:
    scheme, host, port, path = parse_url(url)
    if scheme != "http" or path != "/":
        raise ValueError("Only local http://host:port/ endpoints are allowed")
    if host != "localhost":
        try:
            if not ipaddress.ip_address(host).is_loopback:
                raise ValueError("Only loopback addresses are allowed")
        except ValueError as exc:
            raise ValueError("Only loopback addresses are allowed") from exc
    return host, port


def cases() -> list[tuple[str, str, str]]:
    notice = "/api/v1.0/notice/list?page=1&size=3&keyword="
    return [
        ("baseline", "GET", notice + "RETEST-TC6-SAFE"),
        ("encoded_space", "GET", notice + "a%20b"),
        ("double_encoded_space", "GET", notice + "a%2520b"),
        ("encoded_separator", "GET", notice + "x%26size%3D1"),
        ("double_encoded_separator", "GET", notice + "x%2526size%3D1"),
        ("duplicate_keyword", "GET", notice + "RETEST-TC6-SAFE&keyword=RETEST-TC6-PROBE"),
        ("invalid_percent", "GET", notice + "a%"),
        ("encoded_percent", "GET", notice + "%25"),
        ("double_encoded_letters", "GET", notice + "%254f%254b"),
        ("triple_encoded_letters", "GET", notice + "%25254f%25254b"),
        ("path_baseline", "GET", "/api/v1.0/myinfo/detail"),
        ("path_dot", "GET", "/api/v1.0/myinfo/./detail"),
        ("path_parent", "GET", "/api/v1.0/myinfo/../myinfo/detail"),
        ("path_encoded_slash", "GET", "/api/v1.0/myinfo%2fdetail"),
        ("method_post", "POST", "/api/v1.0/event/appInstallSmsSend"),
        ("method_get", "GET", "/api/v1.0/event/appInstallSmsSend"),
    ]


def send(host: str, port: int, method: str, path: str, prefix: Path) -> dict:
    request = (
        f"{method} {path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "User-Agent: RETEST-URL-QUERY-LOCAL\r\n"
        "Content-Length: 0\r\n"
        "Connection: close\r\n\r\n"
    )
    response = send_raw_http(
        scheme="http", connect_host=host, port=port, request_bytes=request.encode("ascii"), timeout=5
    )
    result = save_raw_http_artifacts(prefix, request, response)
    try:
        body = json.loads(Path(result["body_path"]).read_text(encoding="utf-8"))
        result["backend_path"] = body.get("path")
        result["parsed_path"] = body.get("parsed_path")
        result["query_pairs"] = body.get("query_pairs")
    except (OSError, UnicodeError, json.JSONDecodeError):
        result["backend_path"] = None
        result["parsed_path"] = None
        result["query_pairs"] = None
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--waf-url", default="http://127.0.0.1:9091/")
    parser.add_argument("--backend-url", default="http://127.0.0.1:3009/")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--emit-artifacts-base64", action="store_true")
    parser.add_argument("--waf-log-path")
    args = parser.parse_args()
    waf = local_endpoint(args.waf_url)
    backend = local_endpoint(args.backend_url)
    out = ensure_dir(args.output_dir)
    rows = []
    for name, method, path in cases():
        for side, (host, port) in (("waf", waf), ("backend", backend)):
            result = send(host, port, method, path, out / f"{name}_{side}")
            rows.append({
                "case": name,
                "side": side,
                "method": method,
                "request_target": path,
                "http_code": result["http_code"],
                "backend_path": result["backend_path"] or "",
                "parsed_path": result["parsed_path"] or "",
                "query_pairs": json.dumps(result["query_pairs"], ensure_ascii=False),
                "body_path": Path(result["body_path"]).name,
            })
    dump_json(out / "summary.json", {"scope": "local parser calibration only; not a deployed WAF bypass test", "cases": rows})
    write_csv(out / "summary.csv", list(rows[0]), rows)
    if args.waf_log_path:
        (out / "waf.log").write_bytes(Path(args.waf_log_path).read_bytes())
    if args.emit_artifacts_base64:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for path in sorted(out.iterdir()):
                if path.is_file():
                    archive.add(path, arcname=path.name)
        print("ARTIFACTS_BASE64=" + base64.b64encode(buffer.getvalue()).decode("ascii"), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
