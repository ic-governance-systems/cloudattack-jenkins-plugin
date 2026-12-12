# CAJ8 Jenkins hosting compliance

Status: repository corrections are prepared on the local `hosting-compliance` branch. The official hosting checker has not been rerun against a pushed revision, so this document records implementation evidence, not remote approval.

## Required repository findings

The hosting checker reported 19 required repository findings. The 12 POM findings and seven required repository files are addressed as follows:

| # | Finding | Correction |
| --- | --- | --- |
| 1 | Jenkins BOM version and baseline artifact | Uses `bom-${jenkins.baseline}.x` with required BOM `7499.v83b_a_de8d2a_25`. |
| 2 | Project URL | Uses `https://github.com/jenkinsci/${project.artifactId}-plugin`. |
| 3 | Redundant `maven.compiler.release` | Removed; the Jenkins plugin parent supplies Java 21 compiler configuration. |
| 4 | Redundant `java.level` | Removed; the parent supplies its Java level. |
| 5 | Developer metadata | Removed the POM `developers` element. |
| 6 | Jenkins baseline properties | Defines `jenkins.baseline=2.580` and `jenkins.version=${jenkins.baseline}.3`. |
| 7 | Strict HPI dependency packaging | Sets `hpi.strictBundledArtifacts=true`. |
| 8 | Jenkins CD changelist | Sets `changelist=999999-SNAPSHOT`; the project version is `${changelist}`. |
| 9 | Obsolete dependency override ban | Explicitly sets `banObsoleteDependencyOverrides.skip=false`. |
| 10 | JUnit 4 import ban | Explicitly sets `ban-junit4-imports.skip=false`. |
| 11 | Deprecated Stapler API ban | Explicitly sets `ban-deprecated-stapler.skip=false`. |
| 12 | Commons Lang 2 ban | Explicitly sets `ban-commons-lang-2.skip=false`. |
| 13 | Dependency update configuration | Adds `.github/renovate.json` extending the Jenkins Renovate preset; no automatic merge is configured. |
| 14 | Official Jenkins CI | Adds the archetype Jenkinsfile with Linux Java 25 and Windows Java 21. Real-engine tests remain mandatory and fail closed. |
| 15 | Incrementals Maven configuration | Adds the three requested options to `.mvn/maven.config`. |
| 16 | Maven changelist extension | Adds the official Jenkins Git changelist Maven extension, version 1.13. |
| 17 | Jenkins security scan | Adds the official reusable security scan workflow pinned to the reviewed upstream commit. |
| 18 | Jenkins CD workflow | Adds a manual-only reusable CD workflow. `validate_only` defaults to `true`; no `check_run` trigger or publication was invoked. |
| 19 | Code ownership | Adds the required `* @jenkinsci/cloudattack-plugin-developers` ownership rule. Team creation and membership remain Jenkins organization actions. |

POM evaluation confirmed development version `999999-SNAPSHOT`, Jenkins `2.580.3`, inherited compiler release `21`, strict bundled-artifact mode `true`, and the future Jenkins project URL. The historical candidate workflow now passes its validated `0.1.0-rc.N` or `0.1.0` value as `-Dchangelist`, while retaining the exact source SHA and commit-derived `project.build.outputTimestamp`. It no longer supplies the removed `revision` property. Existing tags and prior candidate evidence are unchanged and do not qualify this source revision.

The official Jenkins `buildPlugin` shared pipeline does not currently expose a per-agent pre-test setup hook for checking out and building this separately maintained Go engine. The Jenkinsfile does not skip or downgrade engine integration tests; those tests fail closed without `cloudattack.test.engine`. GitHub Ubuntu/Windows CI remains responsible for provisioning the pinned Community source and binary. Coordinate an approved engine-provisioning method with Jenkins CI maintainers before treating `ci.jenkins.io` as qualified.

The templates were reviewed from upstream snapshots: `jenkinsci/archetypes` revision `1c4342ce1bd2dd969b64377cff28cd52d5172a2d`, and `jenkinsci/.github` revision `a1886368305bc2ded417a918f787b962e9a17a3b`. The Jenkins security scan reusable workflow is pinned to `jenkins-infra/jenkins-security-scan` revision `da7438f10fecc21e40174d420ef34daae0874122`; the CD reusable workflow is pinned to `jenkins-infra/github-reusable-workflows` revision `c2470861b1ad94810dc0d207b011e0b57bb91bbb`.

## Warning dispositions

| Warning | Disposition |
| --- | --- |
| Direct `org.junit.jupiter:junit-jupiter` dependency duplicates parent test dependencies | Removed; test sources continue to use inherited JUnit Jupiter support. |
| Direct `org.jenkins-ci.main:jenkins-test-harness` duplicates parent test dependencies | Removed; Test Harness remains inherited and required by the existing Harness suites. |
| Direct `org.jenkins-ci.plugins:structs` dependency | Removed after source review confirmed plugin code uses only `@Symbol`, provided by Jenkins core. Release bundle tooling now expects an empty runtime plugin dependency list and rejects stale Structs metadata. |
| `doFill...Items` dropdown permission handling | Six read-only list endpoints now use `hasPermission` and return an empty list when unauthorized: three CLI/job choices require `Jenkins.READ`, and three policy configuration choices require `Jenkins.ADMINISTER`. Validation, execution, report, export, and configuration-write checks retain their original strict enforcement. |

## Informational README dispositions

| Finding | Disposition |
| --- | --- |
| README was too detailed for the repository landing page | README keeps the supported environment, installation overview and usage entry points; detailed instructions remain in `docs/installation.md` and `docs/quickstart.md`. |
| Manual installation information could imply Update Center availability | Manual HPI instructions remain documented. README and installation docs say Jenkins hosting and Update Center availability are pending and do not claim publication. |

## Versioning and release workflow compatibility

Official Jenkins CD uses `${changelist}` with the `999999-SNAPSHOT` development default and the pinned incrementals extension. The historical GitHub release-candidate workflow is deliberately retained for the already-qualified initial `0.1.0-rc.1` path. It overrides only `changelist`; source SHA, canonical Git timestamp, independent HPI digest capture, bundle verification, CycloneDX SBOM and attestations remain bound to the candidate. The manual Jenkins CD workflow is a distinct future release path, not an automatic replacement for old tags or candidate evidence. No release tag or publication workflow was triggered.

The release bundle verifier now records no runtime plugin dependencies for this POM. The HPI manifest may omit `Plugin-Dependencies` or leave it empty; non-empty dependencies are rejected until separately reviewed and represented in the signed candidate metadata. Historical HPI records that contained `structs` remain historical evidence, not installation requirements for a newly built HPI.

## Qualification evidence and remaining gates

CAJ6 is recorded complete on signed commit `8644253be7369778ad3eed26a6518eab08eeb400`, hosted run `48269886697`, with successful Ubuntu and Windows jobs. The existing roadmap records the artifact metadata and its payload inspection limits.

The `0.1.0-rc.1` baseline is source `8ec147cec41edde6098c23a20438db1e96715b43`, workflow run [`48970977456`](https://github.com/ic-governance-systems/cloudattack-jenkins-plugin/actions/runs/48970977456). `gh run view` confirmed the exact source SHA, successful Ubuntu job `150621496115`, successful Windows job `150621496267`, and successful canonical attestation job `150623333663`. Both jobs completed Maven verify, generated and verified their candidate bundles, passed the Surefire report guard, and uploaded HPI/SBOM/checksum/provenance and test-report artifacts. The Ubuntu attestation job completed both provenance and SBOM attestation steps. Those results qualify only that exact older source; they do not qualify the CAJ8 working tree. Local GPG verification of that source commit was unavailable because the corresponding public key was not present, so the hosted run is not represented as signature verification. CAJ8 adds two release-tool regressions: the historical Maven `changelist` override and rejection of stale Structs dependency metadata. Final local qualification is recorded below.

The hosting checker evaluates the remote Jenkins repository. After an owner-reviewed commit is pushed to the hosting-compliance branch, rerun the official Jenkins hosting checker and attach its complete finding report. Do not mark the 19 remote findings closed until that report confirms them.

Owner and infrastructure actions still include: rerun the checker against the pushed source; request/confirm the Jenkins developers team; synchronize GitHub account `ic-governance-systems` with Jenkins user `chad38`; coordinate official `ci.jenkins.io` real-engine provisioning; obtain hosting-team review of the separately distributed engine licensing arrangement; preserve existing signed candidate tags; and finish existing release gates for independent Ubuntu agent/restart, live build report and exports/authorization, controller restart/report retention, trusted filesystem permissions, private vulnerability-reporting contact and dependency-monitoring settings.

## CAJ8 local qualification (2026-12-12)

`mvn -B clean verify` passed in an isolated copy of the CAJ8 working source using Java 21, the pinned Community engine v1.1.0 test executable, and the historical `-Dchangelist=0.1.0-rc.1` override. Surefire reported 52 tests: 51 passed, zero failures, zero errors, and one pre-existing optional skip (`InjectedTest.testProperties(URL)[1]`). All 19 executor tests and all 3 reporting Harness tests ran without skips. The new CLI and policy dropdown authorization tests passed. Surefire guard passed; SpotBugs reported zero findings; Spotless passed. The 50 release-tool tests passed, actionlint passed on all five workflows, and `git diff --check` passed.

The full 78-component CycloneDX 1.6 SBOM generation succeeded. A Maven HPI was produced at 101,130 bytes with SHA-256 `4fd4a8ba4f8f1c4715225df08322f41674989bd8cfde063bf85be35e75df120a`. Its manifest reports plugin `cloudattack`, display name `CloudAttack Security`, version `0.1.0-rc.1`, Jenkins minimum `2.580.3`, Java 21, MIT license, and the future Jenkins SCM URL. `Plugin-Dependencies` is absent/empty; the HPI contains dashboard Jelly resources and no bundled engine. The release bundle tooling also passed its Maven-HPI round-trip regression with an independently captured digest; this exercises packaging and digest checks only, not a release candidate source identity. This HPI is a local inspection artifact built from uncommitted CAJ8 changes; its manifest `Implementation-Build` is the base checkout SHA `5fc660b689b669e3685e5279322857f8f913411c`, so it is not a distribution artifact or evidence that the base commit contains CAJ8 changes. Rebuild from the eventual committed source for candidate qualification.

The test/build source was isolated under `.caj8q`; `work-caj2/` was not read for credentials, modified, reset, or deleted. Hosted CI and the Jenkins hosting checker have not been rerun for CAJ8. Previous CAJ7 run `48970977456` remains evidence only for source `8ec147cec41edde6098c23a20438db1e96715b43`.

CAJ8 is ready for an owner-reviewed commit and remote hosting-check revalidation, not for hosting approval or publication. Before hosting approval, coordinate the official CI engine provisioning limitation and the hosting team's review of the separately distributed engine licensing arrangement. Preserve the owner actions listed above, including the developer-team setup, account synchronization (`ic-governance-systems` / `chad38`), and all pre-existing release acceptance gates.
