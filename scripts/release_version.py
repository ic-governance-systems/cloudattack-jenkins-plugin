#!/usr/bin/env python3
"""Translate an approved initial-release version into Maven CI-friendly fields."""

from __future__ import annotations

import os
import re
import subprocess


VERSION = re.compile(r"^(?P<revision>0\.1\.0)(?P<changelist>-rc\.[1-9][0-9]*)?$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
EPOCH = re.compile(r"^[1-9][0-9]*$")


def validate(version: str) -> tuple[str, str]:
    match = VERSION.fullmatch(version)
    if not match:
        raise ValueError("version must be 0.1.0 or 0.1.0-rc.N (N >= 1)")
    return match.group("revision"), match.group("changelist") or ""


def checkout_revision(source_revision: str, run=subprocess.run) -> str:
    if not COMMIT.fullmatch(source_revision):
        raise ValueError("workflow source revision must be a full lowercase Git SHA")
    try:
        result = run(
            ["git", "rev-parse", "--verify", "HEAD^{commit}"],
            check=True,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as error:
        raise ValueError("Git executable is unavailable; cannot verify the candidate checkout") from error
    except subprocess.CalledProcessError as error:
        raise ValueError(f"Git could not verify the candidate checkout: {error.stderr or error}") from error
    checked_out_revision = result.stdout.strip()
    if not COMMIT.fullmatch(checked_out_revision) or checked_out_revision != source_revision:
        raise ValueError(
            f"checked-out commit {checked_out_revision!r} does not match workflow source {source_revision}"
        )
    return checked_out_revision


def commit_timestamp(source_revision: str, run=subprocess.run) -> tuple[int, str]:
    if not COMMIT.fullmatch(source_revision):
        raise ValueError("source revision must be a full lowercase Git SHA")
    try:
        result = run(["git", "show", "-s", "--format=%ct", source_revision], check=True, capture_output=True, text=True)
    except FileNotFoundError as error:
        raise ValueError("Git executable is unavailable; cannot read candidate commit metadata") from error
    except subprocess.CalledProcessError as error:
        raise ValueError(f"Git could not read candidate commit {source_revision}: {error.stderr or error}") from error
    raw = result.stdout.strip()
    if not EPOCH.fullmatch(raw):
        raise ValueError(f"Git returned an invalid commit timestamp for {source_revision}: {raw!r}")
    epoch = int(raw)
    from datetime import datetime, timezone

    canonical = datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return epoch, canonical


def main() -> int:
    if os.environ.get("GITHUB_REF") != "refs/heads/main":
        raise ValueError("candidate qualification must be dispatched from main")
    version = os.environ.get("RELEASE_VERSION", "")
    revision, changelist = validate(version)
    source_revision = os.environ.get("GITHUB_SHA", "")
    if not COMMIT.fullmatch(source_revision):
        raise ValueError("workflow source revision must be a full lowercase Git SHA")
    checkout_revision(source_revision)
    epoch, timestamp = commit_timestamp(source_revision)
    output = os.environ.get("GITHUB_OUTPUT")
    if not output:
        raise ValueError("GITHUB_OUTPUT is not available")
    with open(output, "a", encoding="utf-8") as stream:
        stream.write(
            f"version={version}\nrevision={revision}\nchangelist={changelist}\noutput_timestamp={timestamp}\nsource_date_epoch={epoch}\n"
        )
    print(f"Validated release version {version} for source {source_revision}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        raise SystemExit(f"release version rejected: {error}") from error
