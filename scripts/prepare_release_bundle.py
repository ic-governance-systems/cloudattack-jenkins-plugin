#!/usr/bin/env python3
"""Create an auditable release candidate bundle from one qualified HPI."""

from __future__ import annotations

import argparse
import io
import hashlib
import json
import os
import re
import shutil
import zipfile
from pathlib import Path


REPOSITORY = "https://github.com/ic-governance-systems/cloudattack-jenkins-plugin"
ENGINE_VERSION = "1.1.0"
ENGINE_REVISION = "5862f5a61ca865170a2fca8566a32d114ba90e97"
EXPECTED_RUNTIME_PLUGIN_DEPENDENCIES: list[str] = []
VERSION_PATTERN = re.compile(r"^0\.1\.0(?:-rc\.[1-9][0-9]*)?$")
SOURCE_PATTERN = re.compile(r"^(?:[0-9a-f]{40}|local-tree-sha256:[0-9a-f]{64})$")
FORBIDDEN_ENTRY = re.compile(
    r"(?i)(cloudattack-community|real-engine-terraform|src/test|work-caj2|"
    r"\.exe$|\.dll$|\.pem$|\.key$|jenkins_home|config\.xml|credentials)"
)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest().upper()


def inspect_hpi(hpi: Path, version: str, source_revision: str) -> dict[str, str]:
    if not VERSION_PATTERN.fullmatch(version):
        raise ValueError(f"Unsupported candidate version: {version}")
    if not SOURCE_PATTERN.fullmatch(source_revision):
        raise ValueError("Source identity must be a full Git SHA or an explicit local source-tree digest")
    with zipfile.ZipFile(hpi) as archive:
        names = archive.namelist()
        if not names or any(name.startswith(("/", "\\")) or "\\" in name or ".." in Path(name).parts for name in names):
            raise ValueError("HPI contains an unsafe archive path")
        forbidden = [name for name in names if FORBIDDEN_ENTRY.search(name)]
        if forbidden:
            raise ValueError(f"HPI contains prohibited content: {forbidden[0]}")
        if "META-INF/MANIFEST.MF" not in names:
            raise ValueError("HPI manifest is missing")
        raw_manifest = archive.read("META-INF/MANIFEST.MF").decode("utf-8")
        headers: dict[str, str] = {}
        for line in raw_manifest.splitlines():
            if line.startswith(" ") and headers:
                last = next(reversed(headers))
                headers[last] += line[1:]
            elif ": " in line:
                key, value = line.split(": ", 1)
                headers[key] = value
        plugin_jar = "WEB-INF/lib/cloudattack.jar"
        if plugin_jar not in names:
            raise ValueError("Embedded CloudAttack plugin JAR is missing")
        with zipfile.ZipFile(io.BytesIO(archive.read(plugin_jar))) as embedded:
            inner_names = embedded.namelist()
            if any(FORBIDDEN_ENTRY.search(name) for name in inner_names):
                raise ValueError("Embedded plugin JAR contains scanner, test, or sensitive material")
            if not any(name.endswith("CloudAttackRunAction/index.jelly") for name in inner_names):
                raise ValueError("Build dashboard Jelly resource is missing")
            if not any(name.endswith("CloudAttackProjectAction/index.jelly") for name in inner_names):
                raise ValueError("Project dashboard Jelly resource is missing")
        if headers.get("Short-Name") != "cloudattack":
            raise ValueError("Unexpected plugin short name")
        if headers.get("Plugin-Version") not in {version, f"{version} ()"}:
            raise ValueError(f"HPI version mismatch: {headers.get('Plugin-Version')!r}")
        if headers.get("Implementation-Build") != source_revision:
            raise ValueError("HPI Implementation-Build does not identify the source revision")
        if headers.get("Jenkins-Version") != "2.580.3":
            raise ValueError("HPI Jenkins baseline is not 2.580.3")
        if headers.get("Java-Version") != "21" or headers.get("Build-Jdk-Spec") != "21":
            raise ValueError("HPI was not built with the qualified Java 21 baseline")
        runtime_dependencies = [
            dependency.strip()
            for dependency in headers.get("Plugin-Dependencies", "").split(",")
            if dependency.strip()
        ]
        if runtime_dependencies != EXPECTED_RUNTIME_PLUGIN_DEPENDENCIES:
            raise ValueError("Unexpected HPI plugin dependencies")
        values = "\n".join(f"{key}: {value}" for key, value in headers.items())
        if "SNAPSHOT" in values.upper() or "PRIVATE-" in values.upper():
            raise ValueError("Release HPI contains a snapshot or private build identifier")
        return headers


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--hpi", type=Path, required=True)
    parser.add_argument("--sbom", type=Path, required=True)
    parser.add_argument("--release-notes", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--source-revision", required=True)
    parser.add_argument("--approved-hpi-sha256", required=True)
    parser.add_argument("--output-timestamp", required=True)
    parser.add_argument("--java-version", default="21")
    parser.add_argument("--maven-version", default="3.9.9")
    args = parser.parse_args()

    if not re.fullmatch(r"[0-9A-Fa-f]{64}", args.approved_hpi_sha256):
        raise ValueError("approved Maven HPI SHA-256 is malformed")
    approved_hpi_sha256 = args.approved_hpi_sha256.upper()
    if not args.hpi.is_file():
        raise ValueError(f"Maven-built HPI is missing: {args.hpi}")
    source_hpi_sha256 = sha256(args.hpi)
    if source_hpi_sha256 != approved_hpi_sha256:
        raise ValueError(
            f"Maven HPI differs from its independently captured digest: path={args.hpi.resolve()} "
            f"expected={approved_hpi_sha256} actual={source_hpi_sha256} "
            f"source_revision={args.source_revision} candidate_version={args.version}"
        )
    print(f"Maven HPI input path: {args.hpi.resolve()}")
    print(f"Maven HPI input size: {args.hpi.stat().st_size} bytes")
    print(f"Maven HPI input SHA-256: {source_hpi_sha256}")
    headers = inspect_hpi(args.hpi, args.version, args.source_revision)
    runtime_dependencies = [
        dependency.strip()
        for dependency in headers.get("Plugin-Dependencies", "").split(",")
        if dependency.strip()
    ]
    sbom_data = json.loads(args.sbom.read_text(encoding="utf-8"))
    if sbom_data.get("bomFormat") != "CycloneDX" or sbom_data.get("specVersion") != "1.6":
        raise ValueError("Expected a CycloneDX 1.6 JSON SBOM")
    if not args.release_notes.is_file():
        raise ValueError("Draft release notes are missing")

    args.output.mkdir(parents=True, exist_ok=False)
    hpi = args.output / "cloudattack.hpi"
    sbom = args.output / "cloudattack-sbom.json"
    notes = args.output / "release-notes.md"
    shutil.copyfile(args.hpi, hpi)
    shutil.copyfile(args.sbom, sbom)
    shutil.copyfile(args.release_notes, notes)
    packaged_hpi_sha256 = sha256(hpi)
    if packaged_hpi_sha256 != approved_hpi_sha256:
        raise ValueError(
            f"Packaged HPI differs from its independently captured digest: path={hpi.resolve()} "
            f"expected={approved_hpi_sha256} actual={packaged_hpi_sha256} "
            f"source_revision={args.source_revision} candidate_version={args.version}"
        )

    provenance = {
        "schema": "cloudattack-release-provenance/v1",
        "plugin": {
            "shortName": headers["Short-Name"],
            "displayName": headers.get("Long-Name", "CloudAttack Security"),
            "version": args.version,
            "sourceRepository": REPOSITORY,
            "sourceRevision": args.source_revision,
            "jenkinsMinimum": headers["Jenkins-Version"],
            "javaMinimum": "21",
            "runtimePluginDependencies": runtime_dependencies,
            "hpiSizeBytes": hpi.stat().st_size,
            "hpiSha256": sha256(hpi),
        },
        "build": {
            "workflowRunId": os.environ.get("GITHUB_RUN_ID", "local-not-hosted"),
            "workflowRunAttempt": os.environ.get("GITHUB_RUN_ATTEMPT", "local"),
            "workflowRef": os.environ.get("GITHUB_WORKFLOW_REF", "local-working-tree"),
            "platform": os.environ.get("RUNNER_OS", os.name),
            "javaVersion": args.java_version,
            "mavenVersion": args.maven_version,
            "outputTimestamp": args.output_timestamp,
        },
        "engineCompatibility": {
            "version": ENGINE_VERSION,
            "testedSourceRevision": ENGINE_REVISION,
            "distribution": "installed separately by the Jenkins administrator; not included in this HPI",
        },
        "dependencies": {
            "jenkinsProvided": ["Jenkins core APIs", "Stapler", "Remoting", "Servlet APIs"],
            "testScope": ["Jenkins Test Harness", "Jenkins JUnit plugin", "JUnit Jupiter/Vintage"],
            "buildPlugins": "Managed by the Jenkins plugin parent POM",
            "sbomSha256": sha256(sbom),
            "sbomComponentCount": len(sbom_data.get("components", [])),
        },
    }
    provenance_path = args.output / "build-provenance.json"
    provenance_path.write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
    checksum_files = [hpi, sbom, notes, provenance_path]
    (args.output / "SHA256SUMS").write_text(
        "".join(f"{sha256(path)}  {path.name}\n" for path in checksum_files), encoding="ascii"
    )
    print(f"Candidate bundle created: {args.output}")
    print(f"Packaged HPI path: {hpi.resolve()}")
    print(f"Packaged HPI size: {hpi.stat().st_size} bytes")
    print(f"Approved and packaged HPI SHA-256: {packaged_hpi_sha256}")
    print(f"SBOM components: {len(sbom_data.get('components', []))}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, zipfile.BadZipFile, json.JSONDecodeError) as error:
        raise SystemExit(f"release bundle rejected: {error}") from error
