#!/usr/bin/env python3
"""Unit tests for release candidate version and artifact fail-closed checks."""

from __future__ import annotations

import hashlib
import io
import os
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from functools import partial
from pathlib import Path
from unittest.mock import patch

import prepare_release_bundle as prepare
import capture_hpi_digest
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
    "\r\n"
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

    def test_checkout_revision_requires_exact_candidate_head(self) -> None:
        matching = subprocess.CompletedProcess([], 0, SOURCE + "\r\n", "")
        calls = []

        def run(arguments, **kwargs):
            calls.append(arguments)
            return matching

        self.assertEqual(SOURCE, release_version.checkout_revision(SOURCE, run))
        self.assertEqual([["git", "rev-parse", "--verify", "HEAD^{commit}" ]], calls)

        mismatch = subprocess.CompletedProcess([], 0, "b" * 40 + "\n", "")
        with self.assertRaisesRegex(ValueError, "does not match workflow source"):
            release_version.checkout_revision(SOURCE, lambda *args, **kwargs: mismatch)

    def test_checkout_revision_reports_missing_commit_and_git_failure(self) -> None:
        def fail(*args, **kwargs):
            raise subprocess.CalledProcessError(128, args[0], stderr="unknown revision")

        with self.assertRaisesRegex(ValueError, "could not verify the candidate checkout"):
            release_version.checkout_revision(SOURCE, fail)
        with self.assertRaisesRegex(ValueError, "Git executable is unavailable"):
            release_version.checkout_revision(SOURCE, lambda *args, **kwargs: (_ for _ in ()).throw(FileNotFoundError()))

    def test_main_accepts_github_actions_metadata_and_writes_canonical_utc(self) -> None:
        source = subprocess.run(
            ["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True
        ).stdout.strip()
        epoch = int(
            subprocess.run(
                ["git", "show", "-s", "--format=%ct", source], check=True, capture_output=True, text=True
            ).stdout.strip()
        )
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "github-output"
            with patch.dict(
                os.environ,
                {
                    "GITHUB_REF": "refs/heads/main",
                    "GITHUB_SHA": source,
                    "GITHUB_OUTPUT": str(output),
                    "RELEASE_VERSION": VERSION,
                },
                clear=False,
            ):
                self.assertEqual(0, release_version.main())

            values = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
            self.assertEqual(VERSION, values["version"])
            self.assertEqual("0.1.0", values["revision"])
            self.assertEqual("-rc.1", values["changelist"])
            self.assertEqual(str(epoch), values["source_date_epoch"])
            self.assertEqual(
                release_version.commit_timestamp(source)[1],
                values["output_timestamp"],
            )
            self.assertRegex(values["output_timestamp"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_main_rejects_non_main_github_ref_before_git_access(self) -> None:
        with patch.dict(
            os.environ,
            {
                "GITHUB_REF": "refs/heads/release-test",
                "GITHUB_SHA": SOURCE,
                "GITHUB_OUTPUT": "unused",
                "RELEASE_VERSION": VERSION,
            },
            clear=False,
        ), patch.object(release_version, "checkout_revision") as checkout, self.assertRaisesRegex(
            ValueError, "dispatched from main"
        ):
            release_version.main()
        checkout.assert_not_called()

    def test_real_full_and_shallow_git_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            clean_git_env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
            subprocess.run(["git", "init", str(root / "full")], check=True, capture_output=True, env=clean_git_env)
            full = root / "full"
            subprocess.run(["git", "-C", str(full), "config", "user.name", "Test"], check=True, env=clean_git_env)
            subprocess.run(["git", "-C", str(full), "config", "user.email", "test@example.invalid"], check=True, env=clean_git_env)
            subprocess.run(["git", "-C", str(full), "config", "commit.gpgsign", "false"], check=True, env=clean_git_env)
            (full / "input.txt").write_text("fixture\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(full), "add", "input.txt"], check=True, env=clean_git_env)
            subprocess.run(["git", "-C", str(full), "commit", "-m", "fixture"], check=True, capture_output=True, env=clean_git_env)
            sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=full, check=True, capture_output=True, text=True, env=clean_git_env).stdout.strip()
            self.assertEqual(sha, release_version.checkout_revision(sha, run=partial(subprocess.run, cwd=full, env=clean_git_env)))
            expected = int(subprocess.run(["git", "show", "-s", "--format=%ct", sha], cwd=full, check=True, capture_output=True, text=True, env=clean_git_env).stdout.strip())
            self.assertEqual(expected, release_version.commit_timestamp(sha, run=partial(subprocess.run, cwd=full, env=clean_git_env))[0])
            shallow = root / "shallow"
            subprocess.run(["git", "clone", "--depth", "1", full.as_uri(), str(shallow)], check=True, capture_output=True, env=clean_git_env)
            shallow_flag = subprocess.run(["git", "rev-parse", "--is-shallow-repository"], cwd=shallow, check=True, capture_output=True, text=True, env=clean_git_env).stdout.strip()
            self.assertEqual("true", shallow_flag)
            self.assertEqual(sha, release_version.checkout_revision(sha, run=partial(subprocess.run, cwd=shallow, env=clean_git_env)))
            shallow_expected = int(subprocess.run(["git", "show", "-s", "--format=%ct", sha], cwd=shallow, check=True, capture_output=True, text=True, env=clean_git_env).stdout.strip())
            self.assertEqual(shallow_expected, release_version.commit_timestamp(sha, run=partial(subprocess.run, cwd=shallow, env=clean_git_env))[0])


class ReleaseBundleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def make_package(self, hpi: Path, approved_digest: str, output: Path) -> subprocess.CompletedProcess[str]:
        sbom = self.root / "cloudattack-sbom.json"
        sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}), encoding="utf-8")
        notes = self.root / "release-notes.md"
        notes.write_text("draft", encoding="utf-8")
        return subprocess.run(
            [
                sys.executable,
                str(Path(prepare.__file__).resolve()),
                "--hpi",
                str(hpi),
                "--sbom",
                str(sbom),
                "--release-notes",
                str(notes),
                "--output",
                str(output),
                "--version",
                VERSION,
                "--source-revision",
                SOURCE,
                "--approved-hpi-sha256",
                approved_digest,
                "--output-timestamp",
                "2026-12-09T00:00:00Z",
            ],
            check=False,
            capture_output=True,
            text=True,
        )

    def test_accepts_expected_hpi(self) -> None:
        hpi = self.root / "candidate.hpi"
        fake_hpi(hpi)
        headers = prepare.inspect_hpi(hpi, VERSION, SOURCE)
        self.assertEqual("cloudattack", headers["Short-Name"])
        self.assertNotIn("Plugin-Dependencies", headers)

    def test_rejects_removed_structs_runtime_dependency(self) -> None:
        hpi = self.root / "candidate.hpi"
        fake_hpi(hpi, MANIFEST.replace("Build-Jdk-Spec: 21\r\n", "Build-Jdk-Spec: 21\r\nPlugin-Dependencies: structs:362.va_b_695ef4fdf9\r\n"))
        with self.assertRaisesRegex(ValueError, "Unexpected HPI plugin dependencies"):
            prepare.inspect_hpi(hpi, VERSION, SOURCE)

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
                        "runtimePluginDependencies": [],
                    },
                }
            )
        )
        (self.root / "SHA256SUMS").write_text(
            "".join(f"{sha(self.root / name)}  {name}\n" for name in verify.FILES), encoding="ascii"
        )
        verify.verify(self.root, VERSION, SOURCE, hpi_hash)
        with self.assertRaisesRegex(ValueError, "HPI digest mismatch"):
            verify.verify(self.root, VERSION, SOURCE, "F" * 64)

    def test_release_package_round_trip_uses_independently_captured_digest(self) -> None:
        hpi = self.root / "target" / "cloudattack.hpi"
        hpi.parent.mkdir()
        fake_hpi(hpi)
        approved, size = capture_hpi_digest.capture(hpi, VERSION, SOURCE)
        self.assertEqual(hpi.stat().st_size, size)
        bundle = self.root / "release-package"
        result = self.make_package(hpi, approved, bundle)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(approved, sha(bundle / "cloudattack.hpi"))
        verify.verify(bundle, VERSION, SOURCE, approved.lower())

    def test_package_rejects_wrong_or_changed_hpi_after_digest_capture(self) -> None:
        approved_hpi = self.root / "approved.hpi"
        selected_hpi = self.root / "selected.hpi"
        fake_hpi(approved_hpi)
        approved, _ = capture_hpi_digest.capture(approved_hpi, VERSION, SOURCE)
        fake_hpi(selected_hpi, MANIFEST.replace("CloudAttack Security", "Different HPI"))

        wrong_selection = self.make_package(selected_hpi, approved, self.root / "wrong-selection")
        self.assertNotEqual(0, wrong_selection.returncode)
        self.assertIn("Maven HPI differs from its independently captured digest", wrong_selection.stderr)
        self.assertIn(approved, wrong_selection.stderr)
        self.assertIn(sha(selected_hpi), wrong_selection.stderr)

        modified_hpi = self.root / "modified.hpi"
        fake_hpi(modified_hpi)
        captured, _ = capture_hpi_digest.capture(modified_hpi, VERSION, SOURCE)
        with modified_hpi.open("ab") as stream:
            stream.write(b"post-capture mutation")
        changed = self.make_package(modified_hpi, captured, self.root / "modified-package")
        self.assertNotEqual(0, changed.returncode)
        self.assertIn("Maven HPI differs from its independently captured digest", changed.stderr)

    def test_package_rejects_missing_and_malformed_approved_digest(self) -> None:
        hpi = self.root / "candidate.hpi"
        fake_hpi(hpi)
        for value in ("", "not-a-digest", "A" * 63):
            with self.subTest(value=value):
                result = self.make_package(hpi, value, self.root / f"bundle-{len(value)}")
                self.assertNotEqual(0, result.returncode)
                self.assertIn("approved Maven HPI SHA-256 is malformed", result.stderr)

    def test_verifier_reports_expected_actual_path_version_and_source(self) -> None:
        hpi = self.root / "cloudattack.hpi"
        fake_hpi(hpi)
        sbom = self.root / "cloudattack-sbom.json"
        sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}), encoding="utf-8")
        notes = self.root / "release-notes.md"
        notes.write_text("draft", encoding="utf-8")
        actual = sha(hpi)
        provenance = self.root / "build-provenance.json"
        provenance.write_text(json.dumps({"plugin": {"hpiSha256": actual}}), encoding="utf-8")
        (self.root / "SHA256SUMS").write_text(
            "".join(f"{sha(self.root / name)}  {name}\n" for name in verify.FILES), encoding="ascii"
        )
        with self.assertRaises(ValueError) as raised:
            verify.verify(self.root, VERSION, SOURCE, "F" * 64)
        message = str(raised.exception)
        for expected in (str(hpi.resolve()), "F" * 64, actual, SOURCE, VERSION):
            self.assertIn(expected, message)

    def test_verifier_rejects_missing_or_malformed_approved_digest(self) -> None:
        hpi = self.root / "candidate.hpi"
        fake_hpi(hpi)
        bundle = self.root / "bundle"
        result = self.make_package(hpi, sha(hpi), bundle)
        self.assertEqual(0, result.returncode, result.stderr)
        for expected in ("", "invalid", "A" * 63):
            with self.subTest(expected=expected), self.assertRaisesRegex(ValueError, "expected HPI SHA-256 is malformed"):
                verify.verify(bundle, VERSION, SOURCE, expected)

    def test_verifier_rejects_checksum_file_digest_inconsistency(self) -> None:
        hpi = self.root / "candidate.hpi"
        fake_hpi(hpi)
        bundle = self.root / "bundle"
        result = self.make_package(hpi, sha(hpi), bundle)
        self.assertEqual(0, result.returncode, result.stderr)
        checksum_file = bundle / "SHA256SUMS"
        lines = checksum_file.read_text(encoding="ascii").splitlines()
        lines = [f"{'0' * 64}  cloudattack.hpi" if line.endswith("  cloudattack.hpi") else line for line in lines]
        checksum_file.write_text("\n".join(lines) + "\n", encoding="ascii")
        with self.assertRaisesRegex(ValueError, "candidate file missing or digest mismatch: cloudattack.hpi"):
            verify.verify(bundle, VERSION, SOURCE, sha(bundle / "cloudattack.hpi"))

    def test_verifier_accepts_lowercase_checksum_entries_and_rejects_inconsistency(self) -> None:
        hpi = self.root / "candidate.hpi"
        fake_hpi(hpi)
        bundle = self.root / "bundle"
        result = self.make_package(hpi, sha(hpi), bundle)
        self.assertEqual(0, result.returncode, result.stderr)
        checksum_file = bundle / "SHA256SUMS"
        checksum_file.write_text(checksum_file.read_text(encoding="ascii").lower(), encoding="ascii")
        verify.verify(bundle, VERSION, SOURCE, sha(bundle / "cloudattack.hpi").lower())

        provenance = bundle / "build-provenance.json"
        provenance_data = json.loads(provenance.read_text(encoding="utf-8"))
        provenance_data["plugin"]["hpiSha256"] = "0" * 64
        provenance.write_text(json.dumps(provenance_data), encoding="utf-8")
        checksum_file.write_text(
            "".join(f"{sha(bundle / name)}  {name}\n" for name in verify.FILES), encoding="ascii"
        )
        with self.assertRaisesRegex(ValueError, "build provenance does not describe"):
            verify.verify(bundle, VERSION, SOURCE, sha(bundle / "cloudattack.hpi"))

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
