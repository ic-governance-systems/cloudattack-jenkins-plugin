#!/usr/bin/env python3
"""Test exact-run provenance and CycloneDX attestation policy enforcement."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import verify_candidate_attestations as attestations


SOURCE = "a" * 40
RUN_ID = "12345"
ATTEMPT = 2
INVOCATION = f"https://github.com/{attestations.REPOSITORY}/actions/runs/{RUN_ID}/attempts/{ATTEMPT}"


class CandidateAttestationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.hpi = self.root / "cloudattack.hpi"
        self.hpi.write_bytes(b"built HPI bytes")
        self.hpi_digest = hashlib.sha256(self.hpi.read_bytes()).hexdigest()
        self.sbom = self.root / "cloudattack-sbom.json"
        self.sbom_document = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"name": "cloudattack", "version": "0.1.0-rc.1"}],
        }
        self.sbom.write_text(json.dumps(self.sbom_document), encoding="utf-8")
        self.certificate = {
            "sourceRepositoryURI": f"https://github.com/{attestations.REPOSITORY}",
            "sourceRepositoryDigest": SOURCE,
            "sourceRepositoryRef": "refs/heads/main",
            "buildSignerURI": attestations.WORKFLOW_URL,
            "buildSignerDigest": SOURCE,
            "runInvocationURI": INVOCATION,
        }
        self.provenance = self.statement(
            attestations.PROVENANCE_TYPE,
            {
                "runDetails": {"metadata": {"invocationId": INVOCATION}},
            },
        )
        self.sbom_attestation = self.statement(attestations.CYCLONEDX_TYPE, self.sbom_document)
        self.run = {
            "id": int(RUN_ID),
            "status": "completed",
            "conclusion": "success",
            "event": "workflow_dispatch",
            "head_branch": "main",
            "head_sha": SOURCE,
            "name": "Release candidate qualification",
            "run_attempt": ATTEMPT,
        }

    def tearDown(self) -> None:
        self.temp.cleanup()

    def statement(self, predicate_type: str, predicate: dict) -> dict:
        return {
            "verificationResult": {
                "signature": {"certificate": self.certificate},
                "statement": {
                    "predicateType": predicate_type,
                    "subject": [{"name": "cloudattack.hpi", "digest": {"sha256": self.hpi_digest}}],
                    "predicate": predicate,
                },
            }
        }

    def run_gh(self, *, run=None, provenance=None, sbom=None):
        run = self.run if run is None else run
        provenance = self.provenance if provenance is None else provenance
        sbom = self.sbom_attestation if sbom is None else sbom

        def invoke(args, **kwargs):
            if args[:2] == ["gh", "api"]:
                value = run
            elif "--predicate-type" in args:
                predicate_type = args[args.index("--predicate-type") + 1]
                value = [provenance if predicate_type == attestations.PROVENANCE_TYPE else sbom]
            else:
                raise AssertionError(f"Unexpected GitHub CLI command: {args}")
            return SimpleNamespace(returncode=0, stdout=json.dumps(value), stderr="")

        return invoke

    def test_accepts_hpi_provenance_and_sbom_bound_to_candidate_run(self) -> None:
        with patch.object(attestations.subprocess, "run", side_effect=self.run_gh()) as gh:
            attestations.verify(self.hpi, self.sbom, SOURCE, RUN_ID)

        commands = [call.args[0] for call in gh.call_args_list]
        verify_commands = [args for args in commands if args[1:3] == ["attestation", "verify"]]
        self.assertEqual(2, len(verify_commands))
        for command in verify_commands:
            self.assertIn("--source-digest", command)
            self.assertIn(SOURCE, command)
            self.assertIn("--source-ref", command)
            self.assertIn("--signer-digest", command)
            self.assertIn(attestations.WORKFLOW, command)
        self.assertEqual(
            [attestations.PROVENANCE_TYPE, attestations.CYCLONEDX_TYPE],
            [command[command.index("--predicate-type") + 1] for command in verify_commands],
        )

    def test_rejects_sbom_that_differs_from_authenticated_predicate(self) -> None:
        self.sbom.write_text(json.dumps({**self.sbom_document, "components": []}), encoding="utf-8")
        with patch.object(attestations.subprocess, "run", side_effect=self.run_gh()), self.assertRaisesRegex(
            ValueError, "does not match the SBOM file"
        ):
            attestations.verify(self.hpi, self.sbom, SOURCE, RUN_ID)

    def test_rejects_wrong_candidate_run_or_attempt(self) -> None:
        for invocation in (
            f"https://github.com/{attestations.REPOSITORY}/actions/runs/54321/attempts/{ATTEMPT}",
            f"https://github.com/{attestations.REPOSITORY}/actions/runs/{RUN_ID}/attempts/1",
        ):
            with self.subTest(invocation=invocation):
                self.certificate["runInvocationURI"] = invocation
                with patch.object(attestations.subprocess, "run", side_effect=self.run_gh()), self.assertRaisesRegex(
                    ValueError, "expected exactly one verified"
                ):
                    attestations.verify(self.hpi, self.sbom, SOURCE, RUN_ID)
                self.certificate["runInvocationURI"] = INVOCATION

    def test_rejects_wrong_source_workflow_or_hpi_subject(self) -> None:
        mutations = (
            ("sourceRepositoryDigest", "f" * 40),
            ("sourceRepositoryRef", "refs/heads/other"),
            ("buildSignerURI", "https://github.com/attacker/release.yml@refs/heads/main"),
            ("buildSignerDigest", "f" * 40),
        )
        for key, value in mutations:
            with self.subTest(key=key):
                self.certificate[key] = value
                with patch.object(attestations.subprocess, "run", side_effect=self.run_gh()), self.assertRaisesRegex(
                    ValueError, "expected exactly one verified"
                ):
                    attestations.verify(self.hpi, self.sbom, SOURCE, RUN_ID)
                self.certificate[key] = {
                    "sourceRepositoryDigest": SOURCE,
                    "sourceRepositoryRef": "refs/heads/main",
                    "buildSignerURI": attestations.WORKFLOW_URL,
                    "buildSignerDigest": SOURCE,
                }[key]

        wrong_subject = self.statement(
            attestations.CYCLONEDX_TYPE,
            self.sbom_document,
        )
        wrong_subject["verificationResult"]["statement"]["subject"][0]["digest"]["sha256"] = "0" * 64
        with patch.object(
            attestations.subprocess, "run", side_effect=self.run_gh(sbom=wrong_subject)
        ), self.assertRaisesRegex(ValueError, "expected exactly one verified"):
            attestations.verify(self.hpi, self.sbom, SOURCE, RUN_ID)

    def test_rejects_provenance_with_wrong_run_invocation_id(self) -> None:
        wrong_provenance = self.statement(
            attestations.PROVENANCE_TYPE,
            {"runDetails": {"metadata": {"invocationId": "other-run"}}},
        )
        with patch.object(
            attestations.subprocess, "run", side_effect=self.run_gh(provenance=wrong_provenance)
        ), self.assertRaisesRegex(ValueError, "does not identify the approved candidate run"):
            attestations.verify(self.hpi, self.sbom, SOURCE, RUN_ID)

    def test_rejects_candidate_run_not_successful_for_exact_source(self) -> None:
        failed_run = dict(self.run, conclusion="failure")
        with patch.object(attestations.subprocess, "run", side_effect=self.run_gh(run=failed_run)), self.assertRaisesRegex(
            ValueError, "not the successful exact-source run"
        ):
            attestations.verify(self.hpi, self.sbom, SOURCE, RUN_ID)

    def test_attestation_cli_failure_is_fail_closed(self) -> None:
        def fail(args, **kwargs):
            if args[:2] == ["gh", "api"]:
                return SimpleNamespace(returncode=0, stdout=json.dumps(self.run), stderr="")
            return SimpleNamespace(returncode=1, stdout="", stderr="attestation not found")

        with patch.object(attestations.subprocess, "run", side_effect=fail), self.assertRaisesRegex(
            ValueError, "attestation not found"
        ):
            attestations.verify(self.hpi, self.sbom, SOURCE, RUN_ID)


if __name__ == "__main__":
    unittest.main(verbosity=2)
