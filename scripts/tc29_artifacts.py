#!/usr/bin/env python3
"""Transfer synthetic TC-29 Job evidence through its completed Pod log."""

from __future__ import annotations

import argparse
import base64
import io
import subprocess
import tarfile
from pathlib import Path


MARKER = "TC29_ARTIFACTS_BASE64="


def emit(source: Path) -> None:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for path in sorted(source.rglob("*")):
            if path.is_file():
                archive.add(path, arcname=str(path.relative_to(source)))
    print(MARKER + base64.b64encode(buffer.getvalue()).decode("ascii"), flush=True)


def recover(log: str, destination: Path) -> None:
    markers = [line[len(MARKER):] for line in log.splitlines() if line.startswith(MARKER)]
    if len(markers) != 1:
        raise ValueError(f"Expected one evidence archive; found {len(markers)}")
    data = base64.b64decode(markers[0], validate=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        members = archive.getmembers()
        if not members or any(not member.isfile() or Path(member.name).is_absolute() or
                              ".." in Path(member.name).parts for member in members):
            raise ValueError("Unexpected archive member")
        destination.mkdir(parents=True, exist_ok=False)
        for member in members:
            source = archive.extractfile(member)
            if source is None:
                raise ValueError("Missing archive member")
            path = destination / member.name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(source.read())
    print(f"Recovered {len(members)} evidence files to {destination}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("emit", "recover"))
    parser.add_argument("path", type=Path)
    parser.add_argument("--namespace")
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
        command += ["-n", args.namespace, "logs", "job/tc29-synthetic-evidence-lab"]
        recover(subprocess.check_output(command, text=True), args.path)


if __name__ == "__main__":
    main()
