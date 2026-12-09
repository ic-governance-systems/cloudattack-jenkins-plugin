#!/usr/bin/env python3
"""Exercise release packaging and verification with the current Maven-built HPI."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import capture_hpi_digest
import verify_release_bundle


ROOT = Path(__file__).resolve().parents[1]


class MavenHpiReleaseFlowTests(unittest.TestCase):
    def test_maven_hpi_passes_package_and_independent_digest_verification(self) -> None:
        hpi = Path(os.environ["CLOUDATTACK_RELEASE_TEST_HPI"])
        sbom = Path(os.environ["CLOUDATTACK_RELEASE_TEST_SBOM"])
        notes = ROOT / "docs" / "releases" / "v0.1.0.md"
        version = os.environ["CANDIDATE_VERSION"]
        source_revision = os.environ["SOURCE_REVISION"]
        approved_digest = os.environ["APPROVED_HPI_SHA256"].upper()
        output_timestamp = os.environ["SOURCE_DATE"]

        actual_digest, size = capture_hpi_digest.capture(hpi, version, source_revision)
        self.assertEqual(approved_digest, actual_digest, "Maven HPI changed after digest approval")

        with tempfile.TemporaryDirectory(prefix="cloudattack-release-hpi-") as temp:
            bundle = Path(temp) / "release-package"
            commands = [
                [
                    sys.executable,
                    str(ROOT / "scripts" / "prepare_release_bundle.py"),
                    "--hpi",
                    str(hpi),
                    "--sbom",
                    str(sbom),
                    "--release-notes",
                    str(notes),
                    "--output",
                    str(bundle),
                    "--version",
                    version,
                    "--source-revision",
                    source_revision,
                    "--approved-hpi-sha256",
                    approved_digest,
                    "--output-timestamp",
                    output_timestamp,
                ],
                [
                    sys.executable,
                    str(ROOT / "scripts" / "verify_release_bundle.py"),
                    "--bundle",
                    str(bundle),
                    "--version",
                    version,
                    "--source-revision",
                    source_revision,
                    "--hpi-sha256",
                    approved_digest,
                ],
            ]
            for command in commands:
                completed = subprocess.run(command, check=False, capture_output=True, text=True)
                self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)

            packaged_hpi = bundle / "cloudattack.hpi"
            packaged_digest, packaged_size = capture_hpi_digest.capture(packaged_hpi, version, source_revision)
            self.assertEqual(approved_digest, packaged_digest)
            self.assertEqual(size, packaged_size)
            verify_release_bundle.verify(bundle, version, source_revision, approved_digest)


if __name__ == "__main__":
    unittest.main(verbosity=2)
