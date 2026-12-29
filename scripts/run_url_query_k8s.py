#!/usr/bin/env python3
"""Run the URL-query parser calibration as an isolated Kubernetes Job."""

from __future__ import annotations

import argparse
import base64
import csv
import io
import json
import os
import subprocess
import tarfile
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
NAMESPACE = "waf-ips-ids-retest"
JOB = "url-query-lab"


def kubectl(kubeconfig: str, *args: str, input_text: str | None = None) -> str:
    command = ["kubectl", "--kubeconfig", kubeconfig, *args]
    result = subprocess.run(command, input=input_text, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(f"{' '.join(command)}: {result.stderr.strip()}")
    return result.stdout


def apply_configmap(kubeconfig: str, name: str, files: list[Path]) -> None:
    definition = kubectl(
        kubeconfig,
        "-n", NAMESPACE, "create", "configmap", name,
        *(f"--from-file={path}" for path in files), "--dry-run=client", "-o", "yaml",
    )
    kubectl(kubeconfig, "-n", NAMESPACE, "apply", "-f", "-", input_text=definition)


def wait_for_probe(kubeconfig: str) -> None:
    deadline = time.monotonic() + 1200
    while time.monotonic() < deadline:
        pods = json.loads(kubectl(kubeconfig, "-n", NAMESPACE, "get", "pods", "-l", f"job-name={JOB}", "-o", "json"))["items"]
        for pod in pods:
            status = pod.get("status", {})
            containers = status.get("containerStatuses", [])
            probe = next((item for item in containers if item["name"] == "probe"), None)
            if probe and "terminated" in probe["state"]:
                code = probe["state"]["terminated"]["exitCode"]
                if code:
                    raise RuntimeError(f"Probe exited {code}; inspect kubectl -n {NAMESPACE} logs job/{JOB} -c probe")
                return
            for item in status.get("initContainerStatuses", []):
                terminated = item.get("state", {}).get("terminated")
                if terminated and terminated["exitCode"]:
                    raise RuntimeError(f"{item['name']} exited {terminated['exitCode']}; inspect its Pod logs")
        time.sleep(5)
    raise RuntimeError(f"Probe timed out; inspect with kubectl -n {NAMESPACE} describe job/{JOB}")


def extract_evidence(log: str, output: Path) -> None:
    marker = next((line.removeprefix("ARTIFACTS_BASE64=") for line in log.splitlines()
                   if line.startswith("ARTIFACTS_BASE64=")), None)
    if marker is None:
        raise RuntimeError("Job completed without an evidence archive")
    output.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(base64.b64decode(marker, validate=True)), mode="r:gz") as archive:
        for member in archive:
            if not member.isfile() or Path(member.name).name != member.name:
                raise RuntimeError(f"Unexpected archive member: {member.name}")
            source = archive.extractfile(member)
            if source is None:
                raise RuntimeError(f"Missing archive member: {member.name}")
            (output / member.name).write_bytes(source.read())
    with (output / "summary.csv").open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    by_case: dict[str, dict[str, dict]] = {}
    for row in rows:
        by_case.setdefault(row["case"], {})[row["side"]] = row
    if len(rows) != 32 or len(by_case) != 16 or any(
        set(pair) != {"waf", "backend"}
        or pair["waf"]["http_code"] != "200"
        or pair["backend"]["http_code"] != "200"
        or pair["waf"]["query_pairs"] != pair["backend"]["query_pairs"]
        or pair["waf"]["parsed_path"] != pair["backend"]["parsed_path"]
        for pair in by_case.values()
    ):
        raise RuntimeError(f"Unexpected result in {output / 'summary.csv'}; Job retained for inspection")
    print(f"16 cases, 32 requests: HTTP 200 and WAF/backend parser parity; {output / 'summary.csv'}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubeconfig", default=os.environ.get("KUBECONFIG", str(Path.home() / ".kube/config")))
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--collect-existing", action="store_true", help="Collect an existing owned Job after an interrupted run")
    args = parser.parse_args()

    if not Path(args.kubeconfig).is_file():
        parser.error("Kubeconfig not found")
    if not args.collect_existing:
        namespace = kubectl(args.kubeconfig, "create", "namespace", NAMESPACE, "--dry-run=client", "-o", "yaml")
        kubectl(args.kubeconfig, "apply", "-f", "-", input_text=namespace)
    existing = subprocess.run(
        ["kubectl", "--kubeconfig", args.kubeconfig, "-n", NAMESPACE, "get", "job", JOB],
        capture_output=True,
    )
    if args.collect_existing and existing.returncode:
        parser.error(f"job/{JOB} does not exist")
    if not args.collect_existing and existing.returncode == 0:
        parser.error(f"job/{JOB} already exists; inspect or remove that Job before a new run")

    if not args.collect_existing:
        lab = ROOT / "assets/docker-coraza-waf-lab"
        apply_configmap(args.kubeconfig, "url-query-waf-source", [
            lab / "waf/main.go", lab / "waf/coraza.conf", lab / "waf/go.mod", lab / "waf/go.sum",
        ])
        apply_configmap(args.kubeconfig, "url-query-backend-source", [
            lab / "backend/server.js", lab / "backend/package.json",
        ])
        apply_configmap(args.kubeconfig, "url-query-runner-source", [
            ROOT / "scripts/run_url_query_lab_probe.py", ROOT / "scripts/http_probe_common.py",
        ])
        kubectl(args.kubeconfig, "apply", "-f", str(ROOT / "deploy/k8s/url-query-job.yaml"))
    print(f"Running {NAMESPACE}/job/{JOB} (probe endpoints: Pod loopback)", flush=True)
    wait_for_probe(args.kubeconfig)
    log = kubectl(args.kubeconfig, "-n", NAMESPACE, "logs", f"job/{JOB}", "-c", "probe")
    extract_evidence(log, Path(args.output_dir))
    kubectl(args.kubeconfig, "-n", NAMESPACE, "delete", "job", JOB, "--wait=true")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
