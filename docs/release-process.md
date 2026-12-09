# Release process

## Release version strategy

Use Maven's CI-friendly `revision` and `changelist` fields with the Jenkins HPI plugin's normal project version metadata:

- Development default: `revision=0.1.0`, `changelist=-SNAPSHOT` → `0.1.0-SNAPSHOT`.
- First candidate: `revision=0.1.0`, `changelist=-rc.1` → `0.1.0-rc.1`.
- Later candidates: `0.1.0-rc.2`, `0.1.0-rc.3`, etc.; never replace an existing candidate.
- Initial stable release: `revision=0.1.0`, empty changelist → `0.1.0`.

Maven supports the conventional `revision`/`changelist` properties for single-project CI builds. Jenkins' own automated plugin release process generally uses incrementals and requires CI on `ci.jenkins.io` plus Jenkins hosting approval. This repository is not enrolled in that process; a manually controlled semantic version is the better fit for the proposed initial `0.1.0` release. See [Maven CI-friendly versions](https://maven.apache.org/guides/mini/guide-maven-ci-friendly.html) and [Jenkins release automation](https://www.jenkins.io/doc/developer/publishing/releasing-cd/).

The `rc` package is a GitHub-only candidate. Jenkins documents that plugin versions containing `rc` may appear in the regular Update Center if submitted there; this project will not upload candidates to Jenkins hosting. Official Jenkins hosting and Update Center publication remain CAJ8/CAJ9 decisions. See [experimental plugin releases](https://www.jenkins.io/doc/developer/publishing/releasing-experimental-updates/).

The candidate build uses `project.build.outputTimestamp` from the source commit time and sets the HPI `Implementation-Build` to the full 40-character source SHA. Maven HPI currently renders an explicitly empty plugin-version description as `Plugin-Version: <version> ()`; the bundle verifier accepts only the exact release version or this empty-description form and rejects snapshot/private identities. It does not add a developer name, timestamp, or private build ID. Local, uncommitted inspection packages use an explicit `local-tree-sha256:<digest>` build identity; the candidate workflow and publication preflight accept only a full Git SHA, so a local package cannot qualify for publication. The project/HPI version remains the selected version; plugin ID and display name remain `cloudattack` and `CloudAttack Security`.

Never reuse a version. If a candidate fails, issue a new RC number. If the stable candidate fails after qualifying as `0.1.0`, do not replace the artifact; choose a new, higher version after reviewing the consequences.

## Candidate qualification

`.github/workflows/release-candidate.yml` is manual-only and requires dispatch from `main`. It checks out the exact dispatched SHA, validates the version input, builds the pinned Community v1.1.0 test engine outside Maven `target`, and runs full `mvn -B clean verify` on Ubuntu and Windows with Java 21 and the pinned Jenkins baseline. It also runs Python release-tool tests, the Surefire guard, SpotBugs, Spotless, package inspection, and the CycloneDX inventory generation.

Each OS uploads its candidate HPI bundle and Surefire reports. The Ubuntu bundle is canonical. A dependent job generates GitHub provenance and SBOM attestations for the exact Ubuntu HPI/SBOM after both matrix jobs pass. The workflow does not run on ordinary pushes, create tags, create releases, or publish to Jenkins.

## Owner approval and publication

`.github/workflows/release-publish.yml` is manual-only. Before it can publish, the maintainer must:

1. Review the successful candidate workflow, test reports, manifest, SBOM, HPI digest, and attestation.
2. Create an owner-authorized, signed annotated tag `v<version>` pointing to the candidate source commit. The workflow requires the tag to exist and its signature to verify; it does not create or push tags.
3. Configure the GitHub `cloudattack-release` environment with required reviewer protection. This repository setting has not been changed by this work.
4. Enable GitHub release immutability at the repository or organization level before the first release. This setting has not been inspected or changed in this work; repository settings require an owner action. GitHub applies immutability only to releases created after enabling it. The publication workflow requires the owner to select `enabled` and the protected-environment reviewer must confirm the setting in repository settings; it does not claim API verification.
5. Dispatch publication with the exact candidate run ID, source SHA, HPI digest, the immutable-release confirmation, and typed `PUBLISH v<version>` confirmation.

The preflight verifies candidate source, workflow identity, successful Ubuntu and Windows jobs, successful attestation, artifact identity/availability, exact bundle checksums, HPI manifest, tag target/signature, and that no release already exists. It rejects publication unless the dispatch explicitly confirms immutable releases are enabled. A protected publication job repeats the checks and attaches the same downloaded HPI, checksum, SBOM, provenance and release notes to a GitHub Release using `--verify-tag`. It does not rebuild the HPI. RC versions are marked as GitHub prereleases. Existing tags/releases fail closed; there is no automated overwrite path. The checkbox is owner attestation, not an API check; the protected environment reviewer must verify the repository setting.

The candidate workflow grants read-only source permissions to build jobs. Only the separate publication job receives `contents: write`; it also requires `actions: read` and `attestations: read`. Actions are pinned to reviewed full commit SHAs. No long-lived publication token, telemetry, engine download, or `pull_request_target` workflow is introduced. Artifacts are retained for 30 days, so owner approval should occur while the candidate remains available; expired candidates must be rebuilt and requalified at a new version.

GitHub Releases are a manual distribution route only. They do not make the plugin official, do not create an Update Center entry, and do not satisfy Jenkins hosting or licensing review.
