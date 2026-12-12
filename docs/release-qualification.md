# Release candidate qualification

## Qualification environment

Candidate release builds must use one exact source SHA on Ubuntu and Windows, Java 21, Jenkins minimum 2.580.3, Maven 3.9.9, and pinned Community v1.1.0 source `5862f5a61ca865170a2fca8566a32d114ba90e97`. The compiled engine is a test tool in the runner's temporary directory, outside Maven `target`; it is not packaged.

Required candidate results:

- `mvn -B clean verify` with zero failures/errors and only the known optional Jenkins injected-properties skip.
- 19 executor tests and 3 reporting Harness tests executed without skips; Surefire guard passes.
- SpotBugs and Spotless pass.
- Python release-tool boundary tests pass.
- HPI version/source/baseline/dependency checks pass; bundled engine, test fixture, sensitive or local development content is rejected.
- CycloneDX 1.6 JSON SBOM, checksums, provenance metadata and release notes describe the exact HPI.
- Ubuntu and Windows candidate artifacts and test reports upload successfully.
- Ubuntu HPI and SBOM attestations verify against the candidate repository/workflow.

Hosted CI #11 remains evidence for the CAJ6 source only. CAJ7 candidate workflow run [48970977456](https://github.com/ic-governance-systems/cloudattack-jenkins-plugin/actions/runs/48970977456) succeeded for source `8ec147cec41edde6098c23a20438db1e96715b43`: Ubuntu job `150621496115`, Windows job `150621496267`, and canonical attestation job `150623333663` passed; both candidate bundles and test-report artifacts uploaded, and provenance/SBOM attestations completed. These results do not cover later CAJ8 changes. No hosted candidate qualification has yet run for the CAJ8 working source.

## Reproducibility method

`project.build.outputTimestamp` is set from the source commit's canonical committer timestamp. The exact same commit, Maven/JDK/Go toolchain, candidate version, source timestamp, pinned engine binary, and dependency lock state must be used for both builds. Build in separate clean work directories, preferably on independent Ubuntu environments. Save both complete build logs and candidate bundles. Compare HPI and embedded plugin JAR SHA-256, unfolded manifests, full archive entry names and hashes, entry timestamps, and CycloneDX component identities. Also inspect `diffoscope` output if archive hashes differ.

The HPI Maven plugin supports normalized output timestamps. Maven's reproducible-build guidance cautions that archives can still differ due to operating system, line endings, JDK, build paths, generated metadata, or dependency/plugin versions. Equal source trees or passing functionality tests are not proof of byte reproducibility. Linux and Windows HPIs are not expected or claimed byte-identical; the Ubuntu HPI is canonical.

## Initial clean-install and upgrade matrix

Use a disposable Jenkins home and `java -jar jenkins.war` for Jenkins 2.580.3 with Java 21. Install any runtime plugin dependencies listed in the exact candidate HPI manifest before installing that HPI through **Manage Jenkins > Plugins > Advanced** (or the standard `.jpi` filesystem install mechanism), then restart. The CAJ8 POM removes the redundant Structs dependency; verify the actual candidate manifest rather than relying on earlier RC evidence. Connect a separate test agent process; do not use the owner's existing Jenkins home.

Check plugin load/version, dependency resolution, Tools UI, policy setup, Freestyle builder, real pinned v1.1.0 scan, safe success, strict gate block, report page and project page, authorized JSON/SARIF exports, controller restart persistence, and that the plugin is not loaded on an incompatible Jenkins baseline. Record the version and digest actually installed.

For upgrade checks, use a synthetic Jenkins home populated from an approved previous development build. Back it up first. Verify tool/policy installation persistence, saved Freestyle job selection, report readability, scan execution, controller restart, and sensitive output behavior. If core or plugin downgrade behavior was not tested, document restoration from a verified backup as the rollback path.

## Current results and limits

CI #11 is the CAJ6 hosted run; the later successful CAJ7 candidate run is recorded above and qualifies only its exact source SHA. CAJ7 local build, reproducibility and clean-install results are recorded below. No Windows/Ubuntu byte parity, CAJ8 hosted qualification, public release, or Jenkins Update Center availability is inferred from those runs.

## CAJ7 local qualification evidence (2026-12-09)

The current CAJ7 changes were qualified in two isolated Windows source copies with Java 21, Maven 3.9.9, candidate version `0.1.0-rc.1`, source identity `local-tree-sha256:3ae068587c70714fb652550875f688b598bc094da2c2f16d985fab596deb851e`, a fixed output timestamp, and the pinned CloudAttack Community v1.1.0 test executable built from revision `5862f5a61ca865170a2fca8566a32d114ba90e97`.

Each full `mvn -B clean verify` reported 51 tests: 50 passed, zero failures, zero errors, and one pre-existing optional skip (`InjectedTest.testProperties(URL)[1]`, because no injected Jenkins properties file exists). The 19 `LauncherEngineExecutorTest` cases and 3 `CloudAttackReportingHarnessTest` cases all ran with zero skips. The Surefire guard passed, SpotBugs reported zero findings, and Spotless passed. The separate release-tool suite passed 20/20 tests, including version validation, archive and checksum tampering, package contents, candidate source/CI/artifact/tag checks, fail-closed API errors, and rejection unless GitHub release immutability is explicitly confirmed. `actionlint` passed for `ci.yml`, `release-candidate.yml`, and `release-publish.yml`; `git diff --check` passed.

The two `clean verify` HPIs are byte-identical. Each is 102,008 bytes with SHA-256 `DCDDFC65675B18C7FE559E1752B4F5B93E08E471069753A1F9B95E25A1A615B7`; the embedded `WEB-INF/lib/cloudattack.jar` is 115,641 bytes with SHA-256 `1ca802af239521945ddc85ded2c36c8d890ccfde82e85449a8216d6d05b4f6e1`. The comparison confirmed identical manifests, 11 outer archive entries, entry contents, and timestamps. The HPI manifest identifies `local-tree-sha256:3ae068587c70714fb652550875f688b598bc094da2c2f16d985fab596deb851e`; it is a local qualification identity, not a Git commit or publishable candidate identity. The HPI declares `Jenkins-Version: 2.580.3`, Java 21, and the single runtime plugin dependency `structs:362.va_b_695ef4fdf9`.

The CycloneDX 1.6 SBOM has 79 components, is 219,783 bytes, and has SHA-256 `D9CCA27A228D0C6D2745A37B90AFD8D9F77399DCF7C885183A35BCC296F45AD0`. The release bundle contains the HPI, SBOM, draft release notes, build provenance and `SHA256SUMS`; `prepare_release_bundle.py` and `verify_release_bundle.py` both passed. The HPI embeds the plugin JAR and dashboard Jelly resources, not the scanner executable or engine source. It contains no test fixture, Jenkins home configuration, credential or private key. The SBOM includes resolved Jenkins-provided graph components, so its component count is not a claim that all listed components are physically bundled; the HPI manifest and archive inspection define the packaging boundary.

The exact HPI was installed in a fresh disposable Jenkins 2.580.3 instance running Java 21 with the declared Structs HPI dependency. Jenkins reached its ready state without plugin-load errors; the plugin API showed CloudAttack active as `0.1.0-rc.1 ()`; `/configureTools/` returned HTTP 200 and contained the CloudAttack CLI installation section. The actual installed HPI returned HTTP 200 from the tool and policy `checkName` routes. This smoke check used no owner Jenkins home and did not execute a remote scan or test restart persistence.

Two nonqualifying `mvn -B clean package -DskipTests` packaging comparisons produced different generated `.stapler` `doCheckName` marker entries for the policy/tool descriptors. They are not candidate artifacts and that command is not the release workflow. The qualified full `clean verify` builds had identical HPI bytes; both validation URLs responded successfully in the installed HPI. The candidate workflow must remain on the full verify path and its hosted outputs must be inspected before approval.

## Release gates still outstanding

At the time of this local CAJ7 qualification record (2026-12-09), no candidate workflow had run for that uncommitted tree. The later hosted CAJ7 run `48970977456` succeeded for exact source `8ec147cec41edde6098c23a20438db1e96715b43`, with Ubuntu, Windows, and canonical attestation jobs passing as recorded above. That evidence does not qualify this later CAJ8 working tree. Local GPG verification of the CAJ7 source commit was unavailable because the corresponding public key was not present; do not infer signature verification from the workflow result. The owner must rerun candidate qualification for a signed, committed CAJ8 source before distribution; Ubuntu remains canonical and Windows remains mandatory.

The following are not proven by local Harness or the clean-install smoke check: independent Ubuntu x86-64 agent execution and agent-service restart; successful and blocked real-engine scans through a separately deployed agent; clean upgrade from the development Jenkins home; live build and project dashboard review; authorized JSON/SARIF download and redaction; unauthorized direct URL rejection; report/configuration persistence after controller restart; build deletion and retention; trusted filesystem permissions; and behavior on an incompatible Jenkins baseline. The consolidated owner procedure is in `docs/installation.md` and `docs/cross-platform-qualification.md`.

Release security actions remain: configure private vulnerability reporting or an approved contact; verify GitHub private reporting, Dependabot alerts/updates, and available secret scanning/push protection settings; enable GitHub release immutability before the first release and confirm it in the owner dispatch and protected-environment review; run a fresh advisory check on the exact hosted candidate SBOM; and obtain owner acceptance of the documented Jenkins Configure/policy-selection/step-removal, trusted-file TOCTOU, inherited environment, heuristic redaction, unreachable-agent termination, and bounded-storage limitations. The publication workflow rejects an absent immutability confirmation but does not change or API-verify that repository setting because it requires Administration read permission, which is not granted to the minimal build token. None of these repository settings or owner actions was performed here. No release tag, GitHub release, Jenkins hosting request, or Update Center submission was created.
