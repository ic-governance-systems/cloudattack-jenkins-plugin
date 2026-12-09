#!/usr/bin/env python3
"""Fail closed when a candidate bundle is missing or differs from its evidence."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import zipfile
from pathlib import Path


FILES = {"cloudattack.hpi", "cloudattack-sbom.json", "release-notes.md", "build-provenance.json"}
VERSION = re.compile(r"^0\.1\.0(?:-rc\.[1-9][0-9]*)?$")
SOURCE = re.compile(r"^(?:[0-9a-f]{40}|local-tree-sha256:[0-9a-f]{64})$")
FORBIDDEN = re.compile(
    r"(?i)(cloudattack-community|real-engine-terraform|src/test|work-caj2|"
    r"\.exe$|\.dll$|\.pem$|\.key$|jenkins_home|config\.xml|credentials)"
)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def verify(directory: Path, version: str, source_revision: str, expected_hpi_sha256: str) -> None:
    if not VERSION.fullmatch(version):
        raise ValueError("release version is outside the initial 0.1.0 release line")
    if not SOURCE.fullmatch(source_revision):
        raise ValueError("expected source must be a full Git SHA or explicit local source-tree digest")
    if not re.fullmatch(r"[0-9A-Fa-f]{64}", expected_hpi_sha256):
        raise ValueError("expected HPI SHA-256 is malformed")
    expected_hpi_sha256 = expected_hpi_sha256.upper()

    checksum_file = directory / "SHA256SUMS"
    if not checksum_file.is_file():
        raise ValueError("SHA256SUMS is missing")
    checksums: dict[str, str] = {}
    for line in checksum_file.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9A-Fa-f]{64})  ([A-Za-z0-9._-]+)", line)
        if not match:
            raise ValueError("SHA256SUMS contains a malformed line")
        checksums[match.group(2)] = match.group(1).upper()
    if set(checksums) != FILES:
        raise ValueError("SHA256SUMS does not list the exact candidate contents")

    hpi = directory / "cloudattack.hpi"
    if not hpi.is_file():
        raise ValueError(
            f"HPI artifact is missing: path={hpi.resolve()} expected={expected_hpi_sha256} "
            f"actual=<missing> source_revision={source_revision} candidate_version={version}"
        )
    actual_hpi_sha256 = digest(hpi)
    if actual_hpi_sha256 != expected_hpi_sha256:
        raise ValueError(
            f"HPI digest mismatch: path={hpi.resolve()} expected={expected_hpi_sha256} "
            f"actual={actual_hpi_sha256} source_revision={source_revision} candidate_version={version}"
        )

    for name, expected in checksums.items():
        path = directory / name
        if not path.is_file() or digest(path) != expected:
            raise ValueError(f"candidate file missing or digest mismatch: {name}")

    with zipfile.ZipFile(hpi) as archive:
        names = archive.namelist()
        if any(name.startswith(("/", "\\")) or "\\" in name or ".." in Path(name).parts for name in names):
            raise ValueError("HPI contains an unsafe archive path")
        if any(FORBIDDEN.search(name) for name in names):
            raise ValueError("HPI contains scanner, source, test, secret, or local configuration material")
        with zipfile.ZipFile(io.BytesIO(archive.read("WEB-INF/lib/cloudattack.jar"))) as embedded:
            inner_names = embedded.namelist()
            if any(FORBIDDEN.search(name) for name in inner_names):
                raise ValueError("embedded plugin JAR contains scanner, test, or sensitive material")
            if not any(name.endswith("CloudAttackRunAction/index.jelly") for name in inner_names):
                raise ValueError("build dashboard Jelly resource is missing")
            if not any(name.endswith("CloudAttackProjectAction/index.jelly") for name in inner_names):
                raise ValueError("project dashboard Jelly resource is missing")
        raw_manifest = archive.read("META-INF/MANIFEST.MF").decode("utf-8")
    headers: dict[str, str] = {}
    for line in raw_manifest.splitlines():
        if line.startswith(" ") and headers:
            key = next(reversed(headers))
            headers[key] += line[1:]
        elif ": " in line:
            key, value = line.split(": ", 1)
            headers[key] = value
    if headers.get("Plugin-Version") not in {version, f"{version} ()"} or headers.get("Implementation-Build") != source_revision:
        raise ValueError("HPI manifest version or source revision does not match the candidate request")
    if (
        headers.get("Jenkins-Version") != "2.580.3"
        or headers.get("Java-Version") != "21"
        or headers.get("Build-Jdk-Spec") != "21"
    ):
        raise ValueError("HPI Jenkins or Java baseline mismatch")
    manifest_text = "\n".join(headers.values()).upper()
    if "SNAPSHOT" in manifest_text or "PRIVATE-" in manifest_text:
        raise ValueError("HPI contains a snapshot or private developer build identity")

    provenance = json.loads((directory / "build-provenance.json").read_text(encoding="utf-8"))
    plugin = provenance.get("plugin", {})
    if (
        provenance.get("schema") != "cloudattack-release-provenance/v1"
        or plugin.get("version") != version
        or plugin.get("sourceRevision") != source_revision
        or not isinstance(plugin.get("hpiSha256"), str)
        or plugin.get("hpiSha256").upper() != expected_hpi_sha256
        or plugin.get("hpiSizeBytes") != hpi.stat().st_size
    ):
        raise ValueError("build provenance does not describe this HPI and source revision")
    if plugin.get("runtimePluginDependencies") != ["structs:362.va_b_695ef4fdf9"]:
        raise ValueError("runtime plugin dependency inventory differs from the qualified HPI")
    sbom = json.loads((directory / "cloudattack-sbom.json").read_text(encoding="utf-8"))
    if sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.6":
        raise ValueError("candidate does not contain CycloneDX 1.6 SBOM")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--source-revision", required=True)
    parser.add_argument("--hpi-sha256", required=True)
    args = parser.parse_args()
    verify(args.bundle, args.version, args.source_revision, args.hpi_sha256)
    print(f"Candidate verified: {args.version} at {args.source_revision}")
    print(f"HPI SHA-256: {args.hpi_sha256.upper()}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, zipfile.BadZipFile, json.JSONDecodeError) as error:
        raise SystemExit(f"candidate rejected: {error}") from error
