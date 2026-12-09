#!/usr/bin/env python3
"""Capture an HPI digest before release packaging and expose it as workflow evidence."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
from pathlib import Path


VERSION = re.compile(r"^0\.1\.0(?:-rc\.[1-9][0-9]*)?$")
SOURCE = re.compile(r"^[0-9a-f]{40}$")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest().upper()


def capture(hpi: Path, version: str, source_revision: str) -> tuple[str, int]:
    if not VERSION.fullmatch(version):
        raise ValueError("candidate version is outside the initial 0.1.0 release line")
    if not SOURCE.fullmatch(source_revision):
        raise ValueError("source revision must be a full lowercase Git SHA")
    if not hpi.is_file():
        raise ValueError(f"Maven-built HPI is missing: {hpi}")
    return sha256(hpi), hpi.stat().st_size


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--hpi", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--source-revision", required=True)
    args = parser.parse_args()

    value, size = capture(args.hpi, args.version, args.source_revision)
    resolved = args.hpi.resolve()
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as stream:
            stream.write(f"sha256={value}\nsize={size}\n")
    evidence_file = args.hpi.parent / "approved-hpi-sha256.txt"
    temporary = evidence_file.with_suffix(".tmp")
    temporary.write_text(value + "\n", encoding="ascii")
    temporary.replace(evidence_file)
    print(f"Approved Maven HPI path: {resolved}")
    print(f"Candidate version: {args.version}")
    print(f"Source revision: {args.source_revision}")
    print(f"Approved Maven HPI size: {size} bytes")
    print(f"Approved Maven HPI SHA-256: {value}")
    print(f"Independent digest evidence: {evidence_file.resolve()}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        raise SystemExit(f"HPI digest capture rejected: {error}") from error
