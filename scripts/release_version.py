#!/usr/bin/env python3
"""Translate an approved initial-release version into Maven CI-friendly fields."""

from __future__ import annotations

import os
import re
import subprocess


VERSION = re.compile(r"^(?P<revision>0\.1\.0)(?P<changelist>-rc\.[1-9][0-9]*)?$")


def validate(version: str) -> tuple[str, str]:
    match = VERSION.fullmatch(version)
    if not match:
        raise ValueError("version must be 0.1.0 or 0.1.0-rc.N (N >= 1)")
    return match.group("revision"), match.group("changelist") or ""


def main() -> int:
    if os.environ.get("GITHUB_REF") != "refs/heads/main":
        raise ValueError("candidate qualification must be dispatched from main")
    version = os.environ.get("RELEASE_VERSION", "")
    revision, changelist = validate(version)
    source_revision = os.environ.get("GITHUB_SHA", "")
    if not re.fullmatch(r"[0-9a-f]{40}", source_revision):
        raise ValueError("workflow source revision must be a full lowercase Git SHA")
    timestamp = subprocess.run(
        ["git", "show", "-s", "--format=%cI", source_revision], check=True, capture_output=True, text=True
    ).stdout.strip()
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d", timestamp):
        raise ValueError("could not read a canonical commit timestamp")
    output = os.environ.get("GITHUB_OUTPUT")
    if not output:
        raise ValueError("GITHUB_OUTPUT is not available")
    with open(output, "a", encoding="utf-8") as stream:
        stream.write(
            f"version={version}\nrevision={revision}\nchangelist={changelist}\noutput_timestamp={timestamp}\n"
        )
    print(f"Validated release version {version} for source {source_revision}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        raise SystemExit(f"release version rejected: {error}") from error
