#!/usr/bin/env python3
"""Run the four Compose retest labs inside one temporary Kubernetes Pod."""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
NAMESPACE = "waf-ips-ids-retest"
POD = "legacy-labs-dind"


def kubectl(kubeconfig: str, *args: str, input_text: str | None = None, timeout: int = 1200) -> str:
    command = ["kubectl", "--kubeconfig", kubeconfig, *args]
    result = subprocess.run(command, input=input_text, text=True, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{' '.join(command)}: {result.stderr.strip()}\n{result.stdout[-1200:]}")
    return result.stdout


def remote(kubeconfig: str, command: str) -> None:
    kubectl(kubeconfig, "-n", NAMESPACE, "exec", POD, "--", "sh", "-lc", "cd /work; " + command)


def run_lab(kubeconfig: str, name: str, helper: str) -> None:
    remote(kubeconfig, f"mkdir -p results/{name}")
    for action in ("up", "probe"):
        if action == "probe" and name in {"sample-origin", "response-origin"}:
            ports = (19090, 19270) if name == "sample-origin" else (18080, 18081, 18082, 18083)
            for port in ports:
                remote(kubeconfig, f"curl --retry 20 --retry-connrefused --retry-delay 1 --max-time 2 -sS http://127.0.0.1:{port}/ -o /dev/null")
        argument = f"/work/results/{name}" if action == "probe" else ""
        remote(kubeconfig, f"bash scripts/{helper} {action} {argument} >results/{name}/{action}.log 2>&1")
    if name in {"multipart", "suricata"}:
        remote(kubeconfig, f"bash scripts/{helper} logs results/{name}")
    else:
        compose = "docker-sample-origin-lab" if name == "sample-origin" else "docker-response-origin-lab"
        remote(kubeconfig, f"docker compose -f assets/{compose}/docker-compose.yml logs --no-color >results/{name}/compose.log")
    print(f"{name}: executed", flush=True)


def run_coraza(kubeconfig: str) -> None:
    remote(kubeconfig, "mkdir -p results/coraza")
    compose = "docker compose -f assets/docker-coraza-waf-lab/docker-compose.yml"
    remote(kubeconfig, f"{compose} up -d --build backend waf >results/coraza/up.log 2>&1")
    remote(kubeconfig, "curl --retry 15 --retry-connrefused --retry-delay 1 --max-time 2 -sS http://127.0.0.1:9091/ -o /dev/null")
    for side, port in (("waf", 9091), ("backend", 3009)):
        remote(kubeconfig, f"python3 scripts/run_tc27_multipart_probe.py --url http://127.0.0.1:{port}/ --output-dir results/coraza/{side}")
    remote(kubeconfig, "python3 scripts/run_url_query_lab_probe.py --output-dir results/coraza/url-query")
    remote(kubeconfig, "python3 scripts/run_tc28_url_differential_probe.py --url http://127.0.0.1:9091/ --backend-url http://127.0.0.1:3009/ --request-target '/search?keyword={value}' --parameter keyword --include-path-variants --include-method-switch --output-dir results/coraza/tc28")
    remote(kubeconfig, f"{compose} logs --no-color >results/coraza/compose.log")
    remote(kubeconfig, f"{compose} exec -T waf cat /var/log/waf/waf.log >results/coraza/waf.log")
    print("coraza: TC-27, TC-28, and URL calibration executed (executor not exposed)", flush=True)


def read_csv(path: Path, expected: int = 10) -> dict[str, str]:
    with path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    if len(rows) != expected:
        raise RuntimeError(f"Expected {expected} cases in {path}; got {len(rows)}")
    return {row["case"]: row["http_code"] for row in rows}


def read_classification(path: Path) -> dict[str, str]:
    records = json.loads(path.read_text(encoding="utf-8"))["records"]
    if len(records) != 10:
        raise RuntimeError(f"Expected 10 classifications in {path}; got {len(records)}")
    return {item["label"]: item["likely_origin"] for item in records}


def validate(output: Path, only_coraza: bool = False) -> None:
    coraza = {side: read_csv(output / "coraza" / side / "summary.csv", 9) for side in ("waf", "backend")}
    if any(rows["baseline_multipart"] != "200" or "000" in rows.values() for rows in coraza.values()):
        raise RuntimeError("Coraza TC-27 control failed")
    if (coraza["waf"]["plain_attack_marker"], coraza["backend"]["plain_attack_marker"]) != ("403", "200"):
        raise RuntimeError("Coraza detection control did not block the plain marker")
    for case in ("duplicate_boundary_param", "utf16le_part_charset", "duplicate_part_content_type"):
        body = json.loads((output / "coraza" / "waf" / f"{case}.body").read_text(encoding="utf-8"))
        if (coraza["waf"][case], coraza["backend"][case]) != ("200", "200") or body.get("parsed_fields", {}).get("q") != "RETEST-TC27-PROBE":
            raise RuntimeError(f"Coraza parser differential changed for {case}")
    with (output / "coraza/url-query/summary.csv").open(newline="", encoding="utf-8") as handle:
        url_rows = list(csv.DictReader(handle))
    url_pairs: dict[str, dict[str, dict]] = {}
    for row in url_rows:
        url_pairs.setdefault(row["case"], {})[row["side"]] = row
    if len(url_rows) != 32 or len(url_pairs) != 16 or any(
        set(pair) != {"waf", "backend"} or
        pair["waf"]["http_code"] != "200" or pair["backend"]["http_code"] != "200" or
        pair["waf"]["query_pairs"] != pair["backend"]["query_pairs"] or
        pair["waf"]["parsed_path"] != pair["backend"]["parsed_path"]
        for pair in url_pairs.values()
    ):
        raise RuntimeError("Coraza URL-query parser parity failed")
    with (output / "coraza/tc28/summary.csv").open(newline="", encoding="utf-8") as handle:
        tc28_rows = list(csv.DictReader(handle))
    tc28_pairs: dict[str, dict[str, dict]] = {}
    for row in tc28_rows:
        tc28_pairs.setdefault(row["case"], {})[row["side"]] = row
    if len(tc28_rows) != 30 or len(tc28_pairs) != 15 or any(set(pair) != {"protected", "backend"} for pair in tc28_pairs.values()):
        raise RuntimeError("TC-28 case coverage incomplete")
    if (tc28_pairs["safe_baseline"]["protected"]["http_code"],
            tc28_pairs["plain_marker_control"]["protected"]["http_code"],
            tc28_pairs["plain_marker_control"]["backend"]["http_code"]) != ("200", "403", "200"):
        raise RuntimeError("TC-28 positive detection control failed")
    for case in ("percent_marker_upper", "percent_marker_lower", "duplicate_safe_first", "duplicate_marker_first"):
        if tc28_pairs[case]["protected"]["http_code"] != "403":
            raise RuntimeError(f"TC-28 model rule no longer detects {case}")
    double_encoded = tc28_pairs["double_percent_marker"]
    if (double_encoded["protected"]["http_code"] != "200" or
            "RETEST-TC28-PROBE" in double_encoded["backend"]["query_pairs"]):
        raise RuntimeError("TC-28 double encoding result changed; check backend value")
    waf_log = (output / "coraza/waf.log").read_text(encoding="utf-8", errors="replace")
    if "Rule 1010: TC28 query marker detected" not in waf_log:
        raise RuntimeError("TC-28 rule 1010 event missing from model WAF log")
    if only_coraza:
        print("Validated: Coraza TC-27 2x9, TC-28 2x15, URL calibration 32", flush=True)
        return

    multipart = {side: read_csv(output / "multipart" / side / "summary.csv") for side in ("waf", "backend", "h2-edge")}
    for side in multipart:
        if multipart[side]["baseline_multipart_safe"] != "200":
            raise RuntimeError(f"Multipart baseline failed on {side}")
    if (multipart["waf"]["attack_multipart_plain"], multipart["backend"]["attack_multipart_plain"],
            multipart["h2-edge"]["attack_multipart_plain"]) != ("403", "200", "403"):
        raise RuntimeError("Multipart detection control did not match WAF/backend/H2 expectations")
    if multipart["waf"] != multipart["h2-edge"]:
        raise RuntimeError("Multipart WAF and H2 edge status maps differ")

    sample = read_classification(output / "sample-origin/classification.json")
    expected_sample = {
        "web_redirect": "front-web-likely", "web_attack_hold": "network-drop-or-hold",
        "front400": "front-web-likely", "front403": "front-nginx-likely",
        "next_auth": "upstream-nextjs-likely", "next_fallback": "upstream-nextjs-likely",
        "next_register": "upstream-nextjs-likely", "appjson_ok": "upstream-app-likely",
        "appjson_fail": "upstream-app-likely", "static_css": "unknown",
    }
    if sample != expected_sample:
        raise RuntimeError("Sample-origin classification changed; inspect evidence")

    origin = read_classification(output / "response-origin/classification.json")
    expected_origin = {
        "edge403": "front-nginx-likely", "spring_pass": "upstream-spring-likely",
        "spring_intercept": "front-nginx-likely", "tomcat_pass": "upstream-tomcat-likely",
        "tomcat_intercept": "front-nginx-likely", "appjson_pass": "upstream-app-likely",
        "spring_direct": "upstream-spring-likely", "tomcat_direct": "upstream-tomcat-likely",
        "appjson_direct": "upstream-app-likely", "hold_direct": "network-drop-or-hold",
    }
    if origin != expected_origin:
        raise RuntimeError("Response-origin classification changed; inspect evidence")

    expected_rc = {
        "get_ok": "0", "post_benign": "0", "get_blocked": "28",
        "header_jndi": "28", "post_jndi_body": "28", "post_unicode_body": "28",
    }
    actual_rc = {path.stem: path.read_text().strip().removeprefix("rc=")
                 for path in (output / "suricata").glob("*.meta")}
    if actual_rc != expected_rc:
        raise RuntimeError(f"Suricata client results changed: {actual_rc}")
    events = [json.loads(line) for line in (output / "suricata/eve.json").read_text().splitlines() if line]
    alerts = {event["alert"]["signature_id"] for event in events
              if event.get("event_type") == "alert" and event.get("alert", {}).get("action") == "blocked"}
    drops = [event for event in events if event.get("event_type") == "drop"]
    if alerts != {9900001, 9900002, 9900003, 9900004} or len(drops) < 4:
        raise RuntimeError(f"Suricata drop evidence incomplete: alerts={alerts}, drops={len(drops)}")
    print("Validated: Coraza TC-27 2x9, TC-28 2x15, URL calibration 32, multipart 3x10, origin labs 10+10, Suricata 2 pass/4 drop", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubeconfig", default=os.environ.get("KUBECONFIG", str(Path.home() / ".kube/config")))
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--collect-existing", action="store_true", help="Collect evidence from an existing runner Pod")
    parser.add_argument("--only-coraza", action="store_true", help="Run just Coraza TC-27 and TC-28 controls")
    args = parser.parse_args()
    output = Path(args.output_dir)
    if output.exists():
        parser.error(f"Output already exists: {output}")
    if not Path(args.kubeconfig).is_file():
        parser.error("Kubeconfig not found")

    existing = subprocess.run(
        ["kubectl", "--kubeconfig", args.kubeconfig, "-n", NAMESPACE, "get", "pod", POD],
        capture_output=True,
    ).returncode == 0
    if args.collect_existing and not existing:
        parser.error(f"Pod {POD} does not exist")
    if not args.collect_existing and existing:
        parser.error(f"Pod {POD} exists; inspect it or use --collect-existing")

    if not args.collect_existing:
        namespace = kubectl(args.kubeconfig, "create", "namespace", NAMESPACE, "--dry-run=client", "-o", "yaml")
        kubectl(args.kubeconfig, "apply", "-f", "-", input_text=namespace)
        kubectl(args.kubeconfig, "apply", "-f", str(ROOT / "deploy/k8s/legacy-labs-runner.yaml"))
        kubectl(args.kubeconfig, "-n", NAMESPACE, "wait", "--for=condition=Ready", f"pod/{POD}", "--timeout=180s", timeout=200)
        kubectl(args.kubeconfig, "-n", NAMESPACE, "exec", POD, "--", "apk", "add", "--no-cache", "python3", "bash", "curl")
        for directory in ("assets", "scripts"):
            kubectl(args.kubeconfig, "-n", NAMESPACE, "cp", str(ROOT / directory), f"{POD}:/work/{directory}")
        if not args.only_coraza:
            for name, helper in (
                ("multipart", "docker_multipart_parser_lab.sh"),
                ("sample-origin", "docker_sample_origin_lab.sh"),
                ("response-origin", "docker_response_origin_lab.sh"),
                ("suricata", "docker_suricata_inline_lab.sh"),
            ):
                run_lab(args.kubeconfig, name, helper)
        run_coraza(args.kubeconfig)

    kubectl(args.kubeconfig, "-n", NAMESPACE, "cp", f"{POD}:/work/results", str(output))
    validate(output, args.only_coraza)
    kubectl(args.kubeconfig, "-n", NAMESPACE, "delete", "pod", POD, "--wait=true")
    print(f"Evidence: {output}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
