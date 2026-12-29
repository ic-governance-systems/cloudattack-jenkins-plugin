#!/usr/bin/env python3
"""Summarize Surefire results and require the complete Jenkins Harness suites to execute."""

import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def main() -> int:
    report_dir = Path(sys.argv[1])
    files = sorted(report_dir.glob("TEST-*.xml")) if report_dir.is_dir() else []
    if not files:
        maven_outcome = os.environ.get("MAVEN_VERIFY_OUTCOME", "unknown")
        if maven_outcome == "failure":
            message = (
                "Maven clean verify failed before Surefire produced XML reports; "
                "tests have no reportable results, so this is a Maven/build-phase failure, "
                "not a reported test assertion failure."
            )
        elif maven_outcome == "skipped":
            message = "Maven clean verify was skipped because a prerequisite failed; no tests ran and no Surefire reports are expected. The workflow remains failed."
        elif maven_outcome == "success":
            message = "Maven clean verify succeeded but produced no Surefire XML reports; failing closed."
        else:
            message = f"Maven outcome={maven_outcome}; no Surefire XML reports found in {report_dir}."
        print(message, file=sys.stderr)
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            with open(summary_path, "a", encoding="utf-8") as summary:
                summary.write(f"## Jenkins plugin test results\n\n{message}\n")
        return 1

    tests = failures = errors = skipped = 0
    executor_tests = executor_skipped = 0
    reporting_tests = reporting_skipped = 0
    csrf_tests = csrf_skipped = 0
    skipped_cases: list[tuple[str, str]] = []

    for report in files:
        root = ET.parse(report).getroot()
        suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
        for suite in suites:
            suite_name = suite.attrib.get("name", "unknown")
            suite_tests = int(suite.attrib.get("tests", "0"))
            suite_failures = int(suite.attrib.get("failures", "0"))
            suite_errors = int(suite.attrib.get("errors", "0"))
            suite_skipped = int(suite.attrib.get("skipped", "0"))
            tests += suite_tests
            failures += suite_failures
            errors += suite_errors
            skipped += suite_skipped
            if suite_name.endswith(".LauncherEngineExecutorTest"):
                executor_tests += suite_tests
                executor_skipped += suite_skipped
            if suite_name.endswith(".CloudAttackReportingHarnessTest"):
                reporting_tests += suite_tests
                reporting_skipped += suite_skipped
            if suite_name.endswith(".CloudAttackStaplerCsrfHarnessTest"):
                csrf_tests += suite_tests
                csrf_skipped += suite_skipped

            for case in suite.findall("testcase"):
                skipped_element = case.find("skipped")
                if skipped_element is None:
                    continue
                detail = skipped_element.attrib.get("message", "") + " " + (skipped_element.text or "")
                match = re.search(r"Assumption failed: ([^\r\n]+)", detail)
                reason = match.group(1).strip() if match else "reported skipped by Surefire"
                skipped_cases.append((f"{suite_name}.{case.attrib.get('name', 'unknown')}", reason))

    passed = tests - failures - errors - skipped
    result = (
        f"Surefire: {tests} reported; {passed} passed; {failures} failed; "
        f"{errors} errors; {skipped} skipped."
    )
    print(result)
    print(f"Executor integration suite: {executor_tests} tests, {executor_skipped} skipped.")
    print(f"Reporting Jenkins Harness suite: {reporting_tests} tests, {reporting_skipped} skipped.")
    print(f"Stapler CSRF Jenkins Harness suite: {csrf_tests} tests, {csrf_skipped} skipped.")
    if skipped_cases:
        print("Skipped test cases:")
        for name, reason in skipped_cases:
            print(f"- {name}: {reason}")

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as summary:
            summary.write(f"## Jenkins plugin test results\n\n{result}\n\n")
            summary.write(f"Executor integration suite: {executor_tests} tests, {executor_skipped} skipped.\n")
            summary.write(f"Reporting Jenkins Harness suite: {reporting_tests} tests, {reporting_skipped} skipped.\n")
            summary.write(f"Stapler CSRF Jenkins Harness suite: {csrf_tests} tests, {csrf_skipped} skipped.\n")
            if skipped_cases:
                summary.write("\nSkipped test cases:\n")
                summary.writelines(f"- `{name}`: {reason}\n" for name, reason in skipped_cases)

    if failures or errors:
        print("Surefire reported failures or errors.", file=sys.stderr)
        return 1
    if executor_tests != 19 or executor_skipped:
        print(
            "Expected all 19 LauncherEngineExecutorTest cases, including the 14-case baseline, pinned real-engine tests, and CAJ5 remote-agent regressions, to execute without skips.",
            file=sys.stderr,
        )
        return 1
    if reporting_tests != 3 or reporting_skipped:
        print(
            "Expected all 3 CloudAttackReportingHarnessTest cases to execute without skips.",
            file=sys.stderr,
        )
        return 1
    if csrf_tests != 1 or csrf_skipped:
        print(
            "Expected the CloudAttackStaplerCsrfHarnessTest case covering POST, crumbs, permissions, and dropdown access to execute without skips.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
