#!/usr/bin/env python3
"""Exercise publication preflight rejection using mocked GitHub API evidence."""

from __future__ import annotations

import json
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import validate_release_candidate as candidate


VERSION = "0.1.0-rc.1"
SOURCE = "a" * 40
TAG_OBJECT = "b" * 40
HPI_SHA256 = "c" * 64
RUN_ID = "12345"


def response(value: dict, returncode: int = 0, stderr: str = "") -> SimpleNamespace:
    return SimpleNamespace(returncode=returncode, stdout=json.dumps(value), stderr=stderr)


class ReleaseCandidatePreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.environment = patch.dict(
            os.environ,
            {
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_REPOSITORY": candidate.REPOSITORY,
                "RELEASE_VERSION": VERSION,
                "CANDIDATE_RUN_ID": RUN_ID,
                "SOURCE_REVISION": SOURCE,
                "HPI_SHA256": HPI_SHA256,
                "PUBLISH_CONFIRMATION": f"PUBLISH v{VERSION}",
                "GITHUB_RELEASE_IMMUTABILITY": "enabled",
            },
            clear=False,
        )
        self.environment.start()
        self.run = {
            "status": "completed",
            "conclusion": "success",
            "event": "workflow_dispatch",
            "head_branch": "main",
            "head_sha": SOURCE,
            "name": "Release candidate qualification",
        }
        self.jobs = [
            {"name": "verify (ubuntu-latest)", "conclusion": "success"},
            {"name": "verify (windows-latest)", "conclusion": "success"},
            {"name": "attest canonical Ubuntu candidate", "conclusion": "success"},
        ]
        self.artifacts = {
            "artifacts": [
                {"name": f"cloudattack-release-{VERSION}-ubuntu-latest", "expired": False, "size_in_bytes": 100}
            ]
        }
        self.tag_ref = {"object": {"type": "tag", "sha": TAG_OBJECT}}
        self.tag = {
            "tag": f"v{VERSION}",
            "object": {"type": "commit", "sha": SOURCE},
            "verification": {"verified": True, "reason": "valid"},
        }

    def tearDown(self) -> None:
        self.environment.stop()

    def api(self, arguments: list[str], **_: object) -> SimpleNamespace:
        endpoint = arguments[-1]
        if endpoint.endswith(f"/actions/runs/{RUN_ID}"):
            return response(self.run)
        if endpoint.endswith(f"/actions/runs/{RUN_ID}/jobs?per_page=100"):
            return response({"jobs": self.jobs})
        if endpoint.endswith(f"/actions/runs/{RUN_ID}/artifacts?per_page=100"):
            return response(self.artifacts)
        if endpoint.endswith(f"/git/ref/tags/v{VERSION}"):
            return response(self.tag_ref)
        if endpoint.endswith(f"/git/tags/{TAG_OBJECT}"):
            return response(self.tag)
        if endpoint.endswith(f"/releases/tags/v{VERSION}"):
            return response({}, returncode=1, stderr="HTTP 404: Not Found")
        raise AssertionError(f"Unexpected GitHub API endpoint: {endpoint}")

    def invoke(self, gh_run=None) -> None:
        with patch.object(candidate.subprocess, "run", side_effect=gh_run or self.api):
            candidate.main()

    def test_accepts_exact_candidate_and_signed_tag_evidence(self) -> None:
        self.invoke()

    def test_rejects_invalid_version_and_source_before_api_access(self) -> None:
        for key, value in (("RELEASE_VERSION", "0.1.0-SNAPSHOT"), ("SOURCE_REVISION", "short")):
            with self.subTest(key=key):
                os.environ[key] = value
                with patch.object(candidate.subprocess, "run") as gh, self.assertRaises(ValueError):
                    candidate.main()
                gh.assert_not_called()
        os.environ["RELEASE_VERSION"] = VERSION
        os.environ["SOURCE_REVISION"] = SOURCE

    def test_rejects_unknown_immutable_release_setting(self) -> None:
        os.environ.pop("GITHUB_RELEASE_IMMUTABILITY")
        with patch.object(candidate.subprocess, "run") as gh, self.assertRaisesRegex(
            ValueError, "immutable releases are enabled"
        ):
            candidate.main()
        gh.assert_not_called()

    def test_rejects_candidate_run_for_a_different_source(self) -> None:
        self.run["head_sha"] = "d" * 40
        with self.assertRaisesRegex(ValueError, "exact-source"):
            self.invoke()

    def test_rejects_missing_required_matrix_or_attestation_job(self) -> None:
        self.jobs.pop()
        with self.assertRaisesRegex(ValueError, "lacks successful Ubuntu, Windows, or attestation"):
            self.invoke()

    def test_rejects_missing_or_expired_canonical_artifact(self) -> None:
        self.artifacts["artifacts"] = []
        with self.assertRaisesRegex(ValueError, "missing, expired, or ambiguous"):
            self.invoke()
        self.artifacts["artifacts"] = [
            {"name": f"cloudattack-release-{VERSION}-ubuntu-latest", "expired": True, "size_in_bytes": 100}
        ]
        with self.assertRaisesRegex(ValueError, "missing, expired, or ambiguous"):
            self.invoke()

    def test_rejects_existing_release(self) -> None:
        def existing_release(arguments: list[str], **kwargs: object) -> SimpleNamespace:
            if arguments[-1].endswith(f"/releases/tags/v{VERSION}"):
                return response({"id": 7})
            return self.api(arguments, **kwargs)

        with self.assertRaisesRegex(ValueError, "already exists"):
            self.invoke(existing_release)

    def test_rejects_unsigned_tag(self) -> None:
        self.tag["verification"]["verified"] = False
        with self.assertRaisesRegex(ValueError, "signed, and target"):
            self.invoke()

    def test_rejects_mismatched_tag_commit_sha(self) -> None:
        self.tag["object"]["sha"] = "e" * 40
        with self.assertRaisesRegex(ValueError, "signed, and target"):
            self.invoke()

    def test_rejects_non_commit_or_missing_tag_object(self) -> None:
        for tag_object in (
            {"type": "tree", "sha": SOURCE},
            {"type": "blob", "sha": SOURCE},
            {"type": "commit"},
            None,
        ):
            with self.subTest(tag_object=tag_object):
                self.tag["object"] = tag_object
                with self.assertRaisesRegex(ValueError, "signed, and target"):
                    self.invoke()
        self.tag["object"] = {"type": "commit", "sha": SOURCE}

    def test_rejects_wrong_tag_name_and_unverified_signature_reason(self) -> None:
        self.tag["tag"] = "v0.1.0"
        with self.assertRaisesRegex(ValueError, "signed, and target"):
            self.invoke()
        self.tag["tag"] = f"v{VERSION}"
        self.tag["verification"]["reason"] = "unsigned"
        with self.assertRaisesRegex(ValueError, "signed, and target"):
            self.invoke()

    def test_fails_closed_when_github_evidence_is_unavailable(self) -> None:
        def unavailable(_: list[str], **__: object) -> SimpleNamespace:
            return response({}, returncode=1, stderr="HTTP 403: Resource not accessible by integration")

        with self.assertRaisesRegex(ValueError, "evidence unavailable"):
            self.invoke(unavailable)


if __name__ == "__main__":
    unittest.main(verbosity=2)
