#!/usr/bin/env python3
"""Check hosted candidate evidence and an owner-created signed release tag."""

from __future__ import annotations

import os
import re
import subprocess
import sys


REPOSITORY = "ic-governance-systems/cloudattack-jenkins-plugin"
VERSION = re.compile(r"^0\.1\.0(?:-rc\.[1-9][0-9]*)?$")
SOURCE = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")


def gh_json(arguments: list[str]) -> dict:
    result = subprocess.run(["gh", "api", *arguments], capture_output=True, text=True)
    if result.returncode:
        raise ValueError(f"GitHub API evidence unavailable ({result.stderr.strip()})")
    import json

    return json.loads(result.stdout)


def gh_absent(arguments: list[str], label: str) -> None:
    result = subprocess.run(["gh", "api", *arguments], capture_output=True, text=True)
    if result.returncode == 0:
        raise ValueError(f"{label} already exists; versions are immutable")
    if "HTTP 404" not in result.stderr and "Not Found" not in result.stderr:
        raise ValueError(f"cannot establish that {label} is absent ({result.stderr.strip()})")


def main() -> int:
    if os.environ.get("GITHUB_REF") != "refs/heads/main":
        raise ValueError("release publication must be dispatched from main")
    if os.environ.get("GITHUB_REPOSITORY") != REPOSITORY:
        raise ValueError("unexpected release repository")
    version = os.environ.get("RELEASE_VERSION", "")
    run_id = os.environ.get("CANDIDATE_RUN_ID", "")
    source = os.environ.get("SOURCE_REVISION", "")
    expected_hpi = os.environ.get("HPI_SHA256", "")
    confirmation = os.environ.get("PUBLISH_CONFIRMATION", "")
    immutability_confirmation = os.environ.get("GITHUB_RELEASE_IMMUTABILITY", "")
    if not VERSION.fullmatch(version):
        raise ValueError("release version must be 0.1.0 or 0.1.0-rc.N")
    if not run_id.isdigit():
        raise ValueError("candidate workflow run ID must be numeric")
    if not SOURCE.fullmatch(source):
        raise ValueError("source revision must be a full Git SHA")
    if not SHA256.fullmatch(expected_hpi):
        raise ValueError("candidate HPI SHA-256 is malformed")
    if confirmation != f"PUBLISH v{version}":
        raise ValueError("typed publication confirmation did not match the requested version")
    if immutability_confirmation != "enabled":
        raise ValueError("owner must confirm GitHub immutable releases are enabled before publication")

    run = gh_json([f"repos/{REPOSITORY}/actions/runs/{run_id}"])
    if (
        run.get("status") != "completed"
        or run.get("conclusion") != "success"
        or run.get("event") != "workflow_dispatch"
        or run.get("head_branch") != "main"
        or run.get("head_sha") != source
        or run.get("name") != "Release candidate qualification"
    ):
        raise ValueError("candidate run is not a successful, exact-source manual qualification run")
    jobs = gh_json([f"repos/{REPOSITORY}/actions/runs/{run_id}/jobs?per_page=100"]).get("jobs", [])
    required_jobs = {
        "verify (ubuntu-latest)",
        "verify (windows-latest)",
        "attest canonical Ubuntu candidate",
    }
    successful_jobs = {job.get("name") for job in jobs if job.get("conclusion") == "success"}
    if not required_jobs.issubset(successful_jobs):
        raise ValueError("candidate run lacks successful Ubuntu, Windows, or attestation jobs")

    artifact_list = gh_json([f"repos/{REPOSITORY}/actions/runs/{run_id}/artifacts?per_page=100"])
    artifact_name = f"cloudattack-release-{version}-ubuntu-latest"
    artifacts = [item for item in artifact_list.get("artifacts", []) if item.get("name") == artifact_name]
    if len(artifacts) != 1 or artifacts[0].get("expired") or artifacts[0].get("size_in_bytes", 0) <= 0:
        raise ValueError("canonical Ubuntu candidate artifact is missing, expired, or ambiguous")

    tag = f"v{version}"
    reference = gh_json([f"repos/{REPOSITORY}/git/ref/tags/{tag}"])
    tag_object = reference.get("object", {})
    if tag_object.get("type") != "tag":
        raise ValueError(f"{tag} must be an owner-created annotated signed tag")
    annotation = gh_json([f"repos/{REPOSITORY}/git/tags/{tag_object.get('sha')}"])
    annotated_object = annotation.get("object")
    verification = annotation.get("verification", {})
    if (
        annotation.get("tag") != tag
        or not isinstance(annotated_object, dict)
        or annotated_object.get("type") != "commit"
        or annotated_object.get("sha") != source
        or verification.get("verified") is not True
        or verification.get("reason") != "valid"
    ):
        raise ValueError("release tag must be verified, signed, and target the candidate source commit")
    gh_absent([f"repos/{REPOSITORY}/releases/tags/{tag}"], f"GitHub release {tag}")
    print(f"Candidate {version} is verified against run {run_id}, source {source}, and signed tag {tag}.")
    print(f"Ubuntu artifact: {artifact_name}; expected HPI SHA-256: {expected_hpi.upper()}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"publication rejected: {error}") from error
