#!/usr/bin/env python3
"""Verify candidate HPI provenance and the authenticated CycloneDX SBOM predicate."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path
from typing import Any


REPOSITORY = "ic-governance-systems/cloudattack-jenkins-plugin"
WORKFLOW = f"{REPOSITORY}/.github/workflows/release-candidate.yml"
WORKFLOW_URL = f"https://github.com/{WORKFLOW}@refs/heads/main"
PROVENANCE_TYPE = "https://slsa.dev/provenance/v1"
CYCLONEDX_TYPE = "https://cyclonedx.org/bom"
SOURCE_SHA = re.compile(r"^[0-9a-f]{40}$")
RUN_ID = re.compile(r"^[1-9][0-9]*$")


def gh_json(arguments: list[str], label: str) -> Any:
    try:
        result = subprocess.run(["gh", *arguments], capture_output=True, text=True, check=False)
    except FileNotFoundError as error:
        raise ValueError("GitHub CLI is unavailable while verifying candidate attestations") from error
    if result.returncode:
        detail = result.stderr.strip() or f"exit code {result.returncode}"
        raise ValueError(f"{label} failed: {detail}")
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise ValueError(f"{label} returned invalid JSON") from error


def hpi_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def validate_run(run: Any, run_id: str, source: str) -> str:
    if not isinstance(run, dict):
        raise ValueError("candidate workflow run response is malformed")
    attempt = run.get("run_attempt")
    if (
        str(run.get("id")) != run_id
        or run.get("status") != "completed"
        or run.get("conclusion") != "success"
        or run.get("event") != "workflow_dispatch"
        or run.get("head_branch") != "main"
        or run.get("head_sha") != source
        or run.get("name") != "Release candidate qualification"
        or not isinstance(attempt, int)
        or attempt < 1
    ):
        raise ValueError("candidate workflow run is not the successful exact-source run being published")
    return f"https://github.com/{REPOSITORY}/actions/runs/{run_id}/attempts/{attempt}"


def attestation_command(path: Path, predicate_type: str, source: str) -> list[str]:
    return [
        "attestation",
        "verify",
        str(path),
        "--repo",
        REPOSITORY,
        "--signer-workflow",
        WORKFLOW,
        "--signer-digest",
        source,
        "--source-digest",
        source,
        "--source-ref",
        "refs/heads/main",
        "--predicate-type",
        predicate_type,
        "--format",
        "json",
    ]


def select_attestation(
    response: Any,
    *,
    predicate_type: str,
    invocation: str,
    source: str,
    hpi_digest: str,
) -> dict[str, Any]:
    if not isinstance(response, list):
        raise ValueError("verified attestation response must be a JSON array")

    matching: list[dict[str, Any]] = []
    for item in response:
        if not isinstance(item, dict):
            continue
        result = item.get("verificationResult")
        if not isinstance(result, dict):
            continue
        signature = result.get("signature", {})
        certificate = signature.get("certificate", {}) if isinstance(signature, dict) else {}
        statement = result.get("statement", {})
        if not isinstance(certificate, dict) or not isinstance(statement, dict):
            continue
        if (
            certificate.get("sourceRepositoryURI") != f"https://github.com/{REPOSITORY}"
            or certificate.get("sourceRepositoryDigest") != source
            or certificate.get("sourceRepositoryRef") != "refs/heads/main"
            or certificate.get("buildSignerURI") != WORKFLOW_URL
            or certificate.get("buildSignerDigest") != source
            or certificate.get("runInvocationURI") != invocation
            or statement.get("predicateType") != predicate_type
        ):
            continue
        subjects = statement.get("subject")
        if not isinstance(subjects, list) or len(subjects) != 1:
            continue
        digest = subjects[0].get("digest", {}) if isinstance(subjects[0], dict) else {}
        if not isinstance(digest, dict) or str(digest.get("sha256", "")).lower() != hpi_digest:
            continue
        matching.append(item)

    if len(matching) != 1:
        raise ValueError(
            f"expected exactly one verified {predicate_type} attestation for source {source} "
            f"and workflow run {invocation}; found {len(matching)}"
        )
    return matching[0]["verificationResult"]["statement"]


def verify(hpi: Path, sbom_path: Path, source: str, run_id: str) -> None:
    if not SOURCE_SHA.fullmatch(source):
        raise ValueError("candidate source revision must be a full lowercase Git SHA")
    if not RUN_ID.fullmatch(run_id):
        raise ValueError("candidate workflow run ID must be numeric")
    if not hpi.is_file() or not sbom_path.is_file():
        raise ValueError("candidate HPI or SBOM file is missing")

    run = gh_json(["api", f"repos/{REPOSITORY}/actions/runs/{run_id}"], "candidate run lookup")
    invocation = validate_run(run, run_id, source)
    actual_hpi_digest = hpi_sha256(hpi)

    provenance_response = gh_json(
        attestation_command(hpi, PROVENANCE_TYPE, source), "HPI provenance attestation verification"
    )
    provenance_statement = select_attestation(
        provenance_response,
        predicate_type=PROVENANCE_TYPE,
        invocation=invocation,
        source=source,
        hpi_digest=actual_hpi_digest,
    )
    predicate = provenance_statement.get("predicate")
    run_details = predicate.get("runDetails", {}) if isinstance(predicate, dict) else {}
    metadata = run_details.get("metadata", {}) if isinstance(run_details, dict) else {}
    if not isinstance(metadata, dict) or metadata.get("invocationId") != invocation:
        raise ValueError("HPI provenance predicate does not identify the approved candidate run attempt")

    sbom_response = gh_json(
        attestation_command(hpi, CYCLONEDX_TYPE, source), "HPI CycloneDX SBOM attestation verification"
    )
    sbom_statement = select_attestation(
        sbom_response,
        predicate_type=CYCLONEDX_TYPE,
        invocation=invocation,
        source=source,
        hpi_digest=actual_hpi_digest,
    )
    try:
        published_sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError("published CycloneDX SBOM is unreadable or invalid JSON") from error
    if not isinstance(published_sbom, dict) or published_sbom.get("bomFormat") != "CycloneDX":
        raise ValueError("published SBOM is not a CycloneDX JSON document")
    if sbom_statement.get("predicate") != published_sbom:
        raise ValueError("authenticated CycloneDX predicate does not match the SBOM file being published")

    print(f"HPI provenance and CycloneDX SBOM attestations verified for {invocation}.")
    print(f"HPI SHA-256: {actual_hpi_digest}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--hpi", type=Path, required=True)
    parser.add_argument("--sbom", type=Path, required=True)
    parser.add_argument("--source-revision", required=True)
    parser.add_argument("--candidate-run-id", required=True)
    args = parser.parse_args()
    verify(args.hpi, args.sbom, args.source_revision, args.candidate_run_id)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"candidate attestation rejected: {error}") from error
