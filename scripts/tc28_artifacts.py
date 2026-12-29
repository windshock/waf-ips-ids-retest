#!/usr/bin/env python3
"""Transfer completed TC-28 Job evidence through its Kubernetes log."""

import argparse
import base64
import io
import subprocess
import tarfile
from pathlib import Path


MARKER = "TC28_ARTIFACTS_BASE64="


def emit(source):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for path in sorted(source.rglob("*")):
            if path.is_file():
                archive.add(path, arcname=str(path.relative_to(source)))
    print(MARKER + base64.b64encode(buffer.getvalue()).decode("ascii"), flush=True)


def recover(log, destination):
    markers = [line[len(MARKER):] for line in log.splitlines() if line.startswith(MARKER)]
    if len(markers) != 1:
        raise ValueError(f"Expected one evidence archive; found {len(markers)}")
    destination.mkdir(parents=True, exist_ok=False)
    data = base64.b64decode(markers[0], validate=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            relative = Path(member.name)
            if not member.isfile() or relative.is_absolute() or ".." in relative.parts:
                raise ValueError("Unexpected archive member")
            source = archive.extractfile(member)
            if source is None:
                raise ValueError("Missing archive member")
            path = destination / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(source.read())
    print(f"Recovered {len(list(destination.rglob('*')))} entries to {destination}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("emit", "recover"))
    parser.add_argument("path", type=Path)
    parser.add_argument("--namespace", help="Namespace for a completed Job")
    parser.add_argument("--kubeconfig", type=Path)
    args = parser.parse_args()
    if args.action == "emit":
        emit(args.path)
    else:
        if not args.namespace:
            parser.error("recover requires --namespace")
        command = ["kubectl"]
        if args.kubeconfig:
            command += ["--kubeconfig", str(args.kubeconfig)]
        command += ["-n", args.namespace, "logs", "job/tc28-evidence-lab", "-c", "probe"]
        log = subprocess.check_output(command, text=True)
        recover(log, args.path)


if __name__ == "__main__":
    main()
