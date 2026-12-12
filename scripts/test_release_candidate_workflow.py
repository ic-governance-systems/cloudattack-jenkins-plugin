#!/usr/bin/env python3
"""Guard release workflow source checkout and mandatory candidate artifact upload."""

from __future__ import annotations

import unittest
from pathlib import Path


WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "release-candidate.yml"


class ReleaseCandidateWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = WORKFLOW.read_text(encoding="utf-8")

    def step_block(self, step_name: str) -> str:
        marker = f"      - name: {step_name}\n"
        self.assertIn(marker, self.workflow)
        return self.workflow.split(marker, 1)[1].split("\n      - name:", 1)[0]

    def test_candidate_checkout_pins_workflow_sha_with_shallow_fetch(self) -> None:
        checkout = self.step_block("Check out exact candidate source")
        self.assertIn("ref: ${{ github.sha }}", checkout)
        self.assertIn("fetch-depth: 1", checkout)
        self.assertIn("persist-credentials: false", checkout)

    def test_historical_candidate_version_overrides_changelist_only(self) -> None:
        verify = self.step_block("Verify, test, run static checks, and package candidate HPI")
        self.assertIn('"-Dchangelist=${{ steps.metadata.outputs.version }}"', verify)
        self.assertNotIn("-Drevision=", verify)
        self.assertIn('"-Dbuild.revision=${{ github.sha }}"', verify)
        self.assertIn('"-Dproject.build.outputTimestamp=${{ steps.metadata.outputs.output_timestamp }}"', verify)

    def test_missing_candidate_bundle_artifacts_fail_the_matrix_job(self) -> None:
        upload = self.step_block("Upload candidate HPI, SBOM, checksum, provenance, and notes")
        self.assertIn("uses: actions/upload-artifact@", upload)
        self.assertIn("path: target/release-package/**", upload)
        self.assertIn("if-no-files-found: error", upload)


if __name__ == "__main__":
    unittest.main(verbosity=2)
