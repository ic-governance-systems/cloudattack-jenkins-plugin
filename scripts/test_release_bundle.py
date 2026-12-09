#!/usr/bin/env python3
"""Unit tests for release candidate version and artifact fail-closed checks."""

from __future__ import annotations

import hashlib
import io
import os
import json
import subprocess
import tempfile
import unittest
import zipfile
from functools import partial
from pathlib import Path

import prepare_release_bundle as prepare
import release_version
import verify_release_bundle as verify


SOURCE = "a" * 40
LOCAL_SOURCE = "local-tree-sha256:" + "b" * 64
VERSION = "0.1.0-rc.1"
MANIFEST = (
    "Manifest-Version: 1.0\r\n"
    "Short-Name: cloudattack\r\n"
    "Long-Name: CloudAttack Security\r\n"
    f"Plugin-Version: {VERSION}\r\n"
    f"Implementation-Build: {SOURCE}\r\n"
    "Jenkins-Version: 2.580.3\r\n"
    "Java-Version: 21\r\n"
    "Build-Jdk-Spec: 21\r\n"
    "Plugin-Dependencies: structs:362.va_b_695ef4fdf9\r\n\r\n"
)


def fake_hpi(path: Path, manifest: str = MANIFEST) -> None:
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as archive:
        archive.writestr("io/jenkins/plugins/cloudattack/CloudAttackRunAction/index.jelly", "")
        archive.writestr("io/jenkins/plugins/cloudattack/CloudAttackProjectAction/index.jelly", "")
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("META-INF/MANIFEST.MF", manifest)
        archive.writestr("WEB-INF/lib/cloudattack.jar", inner.getvalue())


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


class ReleaseVersionTests(unittest.TestCase):
    def test_initial_release_and_candidate_versions(self) -> None:
        self.assertEqual(("0.1.0", ""), release_version.validate("0.1.0"))
        self.assertEqual(("0.1.0", "-rc.1"), release_version.validate("0.1.0-rc.1"))

    def test_rejects_snapshot_unknown_versions_and_invalid_rc(self) -> None:
        for candidate in ("0.1.0-SNAPSHOT", "0.1.1", "0.1.0-rc.0", "v0.1.0"):
            with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                release_version.validate(candidate)

    def test_git_epoch_timestamp_and_lf_or_crlf_output(self) -> None:
        for line_end in ("\n", "\r\n"):
            with self.subTest(line_end=repr(line_end)):
                result = subprocess.CompletedProcess([], 0, "1760000000" + line_end, "")
                epoch, timestamp = release_version.commit_timestamp(SOURCE, lambda *a, **k: result)
                self.assertEqual(1760000000, epoch)
                self.assertTrue(timestamp.endswith("Z"))

    def test_empty_or_invalid_timestamp_rejected(self) -> None:
        for output in ("", "0", "-1", "not-a-date", "1760000000\n1760000001"):
            with self.subTest(output=output), self.assertRaises(ValueError):
                release_version.commit_timestamp(SOURCE, lambda *a, **k: subprocess.CompletedProcess([], 0, output, ""))

    def test_git_failure_and_missing_executable_are_actionable(self) -> None:
        def fail(*args, **kwargs):
            raise subprocess.CalledProcessError(128, args[0], stderr="unknown revision")
        with self.assertRaisesRegex(ValueError, "could not read candidate commit"):
            release_version.commit_timestamp(SOURCE, fail)
        with self.assertRaisesRegex(ValueError, "Git executable is unavailable"):
            release_version.commit_timestamp(SOURCE, lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError()))

    def test_candidate_commit_is_validated_and_passed_to_git(self) -> None:
        called = []
        def run(args, **kwargs):
            called.append(args)
            return subprocess.CompletedProcess(args, 0, "1760000000\n", "")
        release_version.commit_timestamp(SOURCE, run)
        self.assertEqual(["git", "show", "-s", "--format=%ct", SOURCE], called[0])
        with self.assertRaisesRegex(ValueError, "full lowercase Git SHA"):
            release_version.commit_timestamp("f" * 39, run)

    def test_real_full_and_shallow_git_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            clean_git_env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
            subprocess.run(["git", "init", str(root / "full")], check=True, capture_output=True, env=clean_git_env)
            full = root / "full"
            subprocess.run(["git", "-C", str(full), "config", "user.name", "Test"], check=True, env=clean_git_env)
            subprocess.run(["git", "-C", str(full), "config", "user.email", "test@example.invalid"], check=True, env=clean_git_env)
            (full / "input.txt").write_text("fixture\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(full), "add", "input.txt"], check=True, env=clean_git_env)
            subprocess.run(["git", "-C", str(full), "commit", "-m", "fixture"], check=True, capture_output=True, env=clean_git_env)
            sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=full, check=True, capture_output=True, text=True, env=clean_git_env).stdout.strip()
            expected = int(subprocess.run(["git", "show", "-s", "--format=%ct", sha], cwd=full, check=True, capture_output=True, text=True, env=clean_git_env).stdout.strip())
            self.assertEqual(expected, release_version.commit_timestamp(sha, run=partial(subprocess.run, cwd=full, env=clean_git_env))[0])
            shallow = root / "shallow"
            subprocess.run(["git", "clone", "--depth", "1", full.as_uri(), str(shallow)], check=True, capture_output=True, env=clean_git_env)
            shallow_flag = subprocess.run(["git", "rev-parse", "--is-shallow-repository"], cwd=shallow, check=True, capture_output=True, text=True, env=clean_git_env).stdout.strip()
            self.assertEqual("true", shallow_flag)
            shallow_expected = int(subprocess.run(["git", "show", "-s", "--format=%ct", sha], cwd=shallow, check=True, capture_output=True, text=True, env=clean_git_env).stdout.strip())
            self.assertEqual(shallow_expected, release_version.commit_timestamp(sha, run=partial(subprocess.run, cwd=shallow, env=clean_git_env))[0])


class ReleaseBundleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_accepts_expected_hpi(self) -> None:
        hpi = self.root / "candidate.hpi"
        fake_hpi(hpi)
        headers = prepare.inspect_hpi(hpi, VERSION, SOURCE)
        self.assertEqual("cloudattack", headers["Short-Name"])

    def test_accepts_explicit_local_source_identity_for_local_inspection(self) -> None:
        hpi = self.root / "candidate.hpi"
        fake_hpi(hpi, MANIFEST.replace(SOURCE, LOCAL_SOURCE))
        self.assertEqual("cloudattack", prepare.inspect_hpi(hpi, VERSION, LOCAL_SOURCE)["Short-Name"])

    def test_accepts_empty_hpi_version_description(self) -> None:
        hpi = self.root / "candidate.hpi"
        fake_hpi(hpi, MANIFEST.replace(f"Plugin-Version: {VERSION}\r\n", f"Plugin-Version: {VERSION} ()\r\n"))
        self.assertEqual("cloudattack", prepare.inspect_hpi(hpi, VERSION, SOURCE)["Short-Name"])

    def test_rejects_snapshot_and_private_build_identity(self) -> None:
        hpi = self.root / "candidate.hpi"
        fake_hpi(hpi, MANIFEST.replace(VERSION, "0.1.0-SNAPSHOT"))
        with self.assertRaisesRegex(ValueError, "version mismatch"):
            prepare.inspect_hpi(hpi, VERSION, SOURCE)
        fake_hpi(hpi, MANIFEST.replace(VERSION, VERSION + " (private-build)"))
        with self.assertRaisesRegex(ValueError, "version mismatch"):
            prepare.inspect_hpi(hpi, VERSION, SOURCE)

    def test_rejects_bundled_engine_or_test_fixture(self) -> None:
        hpi = self.root / "candidate.hpi"
        fake_hpi(hpi)
        with zipfile.ZipFile(hpi, "a") as archive:
            archive.writestr("WEB-INF/classes/cloudattack-community.exe", b"fixture")
        with self.assertRaisesRegex(ValueError, "prohibited content"):
            prepare.inspect_hpi(hpi, VERSION, SOURCE)

    def test_verifier_rejects_tampered_hpi_digest(self) -> None:
        hpi = self.root / "cloudattack.hpi"
        fake_hpi(hpi)
        sbom = self.root / "cloudattack-sbom.json"
        sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}))
        notes = self.root / "release-notes.md"
        notes.write_text("draft")
        provenance = self.root / "build-provenance.json"
        hpi_hash = sha(hpi)
        provenance.write_text(
            json.dumps(
                {
                    "schema": "cloudattack-release-provenance/v1",
                    "plugin": {
                        "version": VERSION,
                        "sourceRevision": SOURCE,
                        "hpiSha256": hpi_hash,
                        "hpiSizeBytes": hpi.stat().st_size,
                        "runtimePluginDependencies": ["structs:362.va_b_695ef4fdf9"],
                    },
                }
            )
        )
        (self.root / "SHA256SUMS").write_text(
            "".join(f"{sha(self.root / name)}  {name}\n" for name in verify.FILES), encoding="ascii"
        )
        verify.verify(self.root, VERSION, SOURCE, hpi_hash)
        with self.assertRaisesRegex(ValueError, "approved candidate digest"):
            verify.verify(self.root, VERSION, SOURCE, "F" * 64)

    def test_verifier_rejects_missing_or_tampered_checksum_entry(self) -> None:
        with self.assertRaisesRegex(ValueError, "SHA256SUMS is missing"):
            verify.verify(self.root, VERSION, SOURCE, "A" * 64)

        for name in verify.FILES:
            (self.root / name).write_text("placeholder", encoding="utf-8")
        (self.root / "SHA256SUMS").write_text("A" * 64 + "  cloudattack.hpi\n", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "exact candidate contents"):
            verify.verify(self.root, VERSION, SOURCE, "A" * 64)

    def test_source_revision_is_required(self) -> None:
        hpi = self.root / "candidate.hpi"
        fake_hpi(hpi)
        with self.assertRaisesRegex(ValueError, "full Git SHA or an explicit local source-tree digest"):
            prepare.inspect_hpi(hpi, VERSION, "dirty-working-tree")

    def test_java_build_baseline_is_required(self) -> None:
        hpi = self.root / "candidate.hpi"
        fake_hpi(hpi, MANIFEST.replace("Java-Version: 21\r\n", "Java-Version: 17\r\n"))
        with self.assertRaisesRegex(ValueError, "qualified Java 21 baseline"):
            prepare.inspect_hpi(hpi, VERSION, SOURCE)


if __name__ == "__main__":
    unittest.main(verbosity=2)
