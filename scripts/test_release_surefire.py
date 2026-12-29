"""Regression tests for the fail-closed hosted Surefire report guard."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


GUARD = Path(__file__).resolve().parents[1] / ".github" / "scripts" / "report-surefire.py"


class SurefireGuardTests(unittest.TestCase):
    def run_guard(self, report_dir: Path, outcome: str) -> subprocess.CompletedProcess[str]:
        environment = os.environ.copy()
        environment["MAVEN_VERIFY_OUTCOME"] = outcome
        return subprocess.run(
            [sys.executable, str(GUARD), str(report_dir)],
            capture_output=True,
            text=True,
            check=False,
            env=environment,
        )

    @staticmethod
    def write_suite(report_dir: Path, name: str, tests: int) -> None:
        report_dir.mkdir(parents=True, exist_ok=True)
        (report_dir / f"TEST-{name}.xml").write_text(
            f'<testsuite name="{name}" tests="{tests}" failures="0" errors="0" skipped="0"/>',
            encoding="utf-8",
        )

    def test_guard_requires_all_executor_reporting_and_csrf_suites(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            report_dir = Path(temporary)
            self.write_suite(report_dir, "io.example.LauncherEngineExecutorTest", 19)
            self.write_suite(report_dir, "io.example.CloudAttackReportingHarnessTest", 3)
            self.write_suite(report_dir, "io.example.CloudAttackStaplerCsrfHarnessTest", 1)

            result = self.run_guard(report_dir, "success")

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("Surefire: 23 reported; 23 passed; 0 failed; 0 errors; 0 skipped.", result.stdout)
        self.assertIn("Stapler CSRF Jenkins Harness suite: 1 tests, 0 skipped.", result.stdout)

    def test_guard_rejects_missing_csrf_harness_suite(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            report_dir = Path(temporary)
            self.write_suite(report_dir, "io.example.LauncherEngineExecutorTest", 19)
            self.write_suite(report_dir, "io.example.CloudAttackReportingHarnessTest", 3)

            result = self.run_guard(report_dir, "success")

        self.assertNotEqual(0, result.returncode)
        self.assertIn("Expected the CloudAttackStaplerCsrfHarnessTest case", result.stderr)

    def test_guard_distinguishes_maven_skipped_from_success_without_reports(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            report_dir = Path(temporary) / "reports"
            skipped = self.run_guard(report_dir, "skipped")
            successful = self.run_guard(report_dir, "success")

        self.assertNotEqual(0, skipped.returncode)
        self.assertIn("was skipped because a prerequisite failed", skipped.stderr)
        self.assertNotEqual(0, successful.returncode)
        self.assertIn("succeeded but produced no Surefire XML reports", successful.stderr)


if __name__ == "__main__":
    unittest.main()
