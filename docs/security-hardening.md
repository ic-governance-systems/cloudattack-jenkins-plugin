# CAJ6 security hardening assessment

Assessment date: 2026-12-09. This document records implementation and verification boundaries; it does not claim production release readiness.

## Dependency inventory and advisory review

The CAJ8 POM has no direct plugin runtime dependency: plugin code uses only Jenkins core APIs, including core's `@Symbol`. Jenkins APIs, Stapler, Remoting, servlet APIs and Jenkins-provided libraries are supplied by Jenkins and are not embedded in the HPI. The test graph inherits Jenkins Test Harness/JUnit test support from the Jenkins plugin parent. The pinned Community engine is checked out and built only as a CI/test input; it is not a Maven runtime dependency or HPI content. Build-time plugins are managed through the Jenkins plugin parent and include HPI packaging, Surefire, SpotBugs and Spotless.

The Structs Plugin advisory CVE-2024-39458 affects `337.v1b_04ea_4df7c8` and earlier. The resolved `362.va_b_695ef4fdf9` is newer than the fixed version. The latest Jenkins advisory index reviewed (2026-11-25) lists no advisory for Structs or CloudAttack; the 2026-10-28 core advisory affects LTS through 2.580.1. The plugin test minimum is raised to 2.580.3, the latest LTS reported by the official Jenkins changelog on 2026-12-09. This change does not protect operators who run older vulnerable controllers; deployment must use patched Jenkins core and plugins.

Sources reviewed: [Jenkins Security Advisories](https://www.jenkins.io/security/advisory/), [2026-10-28 Jenkins core advisory](https://www.jenkins.io/security/advisory/2026-10-28/), [2026-11-25 Jenkins advisory index](https://www.jenkins.io/security/advisory/), [Structs plugin security warning](https://plugins.jenkins.io/structs/), [NVD CVE-2024-39458](https://nvd.nist.gov/vuln/detail/CVE-2024-39458), [Jenkins LTS changelog](https://www.jenkins.io/changelog-stable/).

This was a point-in-time manual dependency/advisory review, not continuous monitoring. GitHub Dependabot security updates are disabled for this repository; the owner should enable dependency alerts/updates and review generated proposals. No automated OSV scan or complete third-party software composition analysis result is claimed. Maven runtime and test trees can be regenerated with `mvn -B dependency:tree -Dscope=runtime` and `mvn -B dependency:tree -Dscope=test`. The CAJ6 working tree produced a CycloneDX 1.6 JSON/XML inventory with 79 resolved components using a one-off build plugin invocation; it adds no project dependency. The JSON is retained as a qualification artifact, not committed as a release SBOM. Bind a release SBOM to the final signed source revision and HPI.

## Execution and environment

The plugin builds argument lists and launches the absolute, verified executable through Jenkins `Launcher`; paths with spaces remain individual arguments. It does not concatenate shell commands. The subprocess runs as the agent service/job identity with inherited agent/build environment. The plugin does not print environment variable values, but credentials explicitly bound to the job can be visible to the scanner process. There is no portable Jenkins Launcher call that replaces every inherited agent-service variable while preserving supported Windows/Linux operation. Use separate agents, a minimal service environment, and do not bind cloud credentials to scan jobs unless the scanner strictly needs them.

Timeout and interruption handling terminate the available `Proc` and remove plugin-created policy configuration where Remoting remains available. An offline agent can prevent remote cleanup, so orphan process termination is not guaranteed. Use OS process limits and agent service supervision.

## Filesystem and race analysis

Workspace inputs are relative to the real workspace, regular files, resolved on the agent and checked with Jenkins `FilePath.isDescendant`; links resolving inside are accepted and links resolving outside are rejected. Inputs are capped at 128 MiB. Trusted executable paths are absolute, canonicalized, regular, executable, limited to 512 MiB, and SHA-256 checked before version verification. Baselines/exceptions are simple files below the configured administrator directory, canonicalized, regular, capped at 16 MiB and digest checked. Temporary policy configuration is created on the agent through Jenkins `FilePath` and deleted in a `finally` block where reachable.

Validation and later file use remain separate operations. A principal able to write the executable/policy directory, agent temporary directory or workspace under the same OS identity may replace a checked file. Symlink checks do not eliminate races, and Java NIO portable APIs do not provide a universal race-free open-and-verify guarantee. The implementation does not copy policy files into another writable location: without a protected destination and exact verified-byte handoff, a copy would not establish a stronger trust boundary. Keep trusted directories administrator-writable and agent-readable; do not share those agents with untrusted jobs.

## Authorization, reports, and input limits

Global installations and policies require `Jenkins.ADMINISTER`. Build and project pages, report links, JSON and SARIF endpoints enforce `Item.READ`; direct URL checks are included in the Harness suite. No state-changing plugin endpoint was added. Jelly escape-by-default prevents scanner strings from becoming markup. Reports retain a bounded allowlist only; direct JSON/SARIF output is generated from the same model and uses fixed attachment names, UTF-8 content types and `nosniff`.

Resource limits include 128 MiB input, 16 MiB report output, 8 KiB retained engine diagnostic bytes in memory, 5,000 validated findings, 100 retained finding details per scan, 20 scan records per build, 30 builds per project history request, 8 KiB finding text fields and JSON nesting depth 64. A single configured timeout covers identity and scan execution. Jenkins/OS controls must additionally bound aggregate concurrency, CPU, memory, agent disk, controller disk and build retention.

The engine report's privacy marker and schema validation are necessary but do not prove that arbitrary new fields are safe. The plugin only stores recognized fields and normalizes/redacts display values. Heuristic redaction is defense in depth and cannot detect every secret format. Raw input, scanner stdout/stderr, agent paths, policy paths, credentials and infrastructure evidence are not persisted.

## Policy enforcement boundary

The plugin enforces selected administrator policy values and blocks incomplete/invalid results according to that policy. A user with Jenkins job `Configure` permission can select another configured policy, clear the optional policy selection, or remove the scanner step. The plugin does not implement organization-wide mandatory policy enforcement. Restrict job configuration, use protected job definitions and audit changes.

## CAJ6 local qualification evidence

On 2026-12-09, Java 21 `mvn -B clean verify` passed in an isolated source copy based on signed CAJ5 commit `8247db43bcae1c0afa7e1d6d1b8c576187cdce42`. Surefire reported 51 tests: 50 passed, zero failures, zero errors, one pre-existing optional `InjectedTest.testProperties(URL)[1]` skip because no injected properties file exists. All 19 executor tests and all 3 reporting Harness tests ran without skips. The Surefire guard passed and classified the single existing skip; SpotBugs passed with zero findings; Spotless passed. New parser cases rejected malformed UTF-8 and JSON nesting beyond 64 levels; reporting tests verified representative token redaction. Existing tests exercised actual Jenkins Harness report routes, authorization, persistence, exports, concurrency, interruption, real-engine execution and policy integrity. The pinned test engine was Community v1.1.0 revision `5862f5a61ca865170a2fca8566a32d114ba90e97`.

The inspected fresh HPI is plugin `0.1.0-SNAPSHOT`, Jenkins minimum 2.580.3, Java 21, size 101,621 bytes, SHA-256 `931B91CE5D30A77BF27F35AF85AB72C7E122CA54AE5F4FA938ECB706DBEBA696`. Manifest build identity: `private-12/09/2026 00:35-Chaid`; it does not embed a source revision. Its plugin dependency is `structs:362.va_b_695ef4fdf9`. The HPI contains the dashboard Jelly resources and no scanner executable, engine source, Jenkins local configuration, private key or credentials. The working-tree source changes are uncommitted and based on the signed CAJ5 commit; the HPI identity must not be represented as a signed/committed build.

The CycloneDX 1.6 JSON inventory has 79 components, size 219,756 bytes, SHA-256 `89FCF0D6E3D245719CD14A46C7DABBD7EE57B9AD2929330BFD1C40E93AAA1772`; XML is also retained. HPI, SBOM and Surefire report copies are in ignored `target/caj6-evidence/`. These are local qualification artifacts only. They do not qualify the CAJ6 working tree in hosted CI.

## Release review status

CAJ6 local automated qualification is complete, but production release is **not ready**. Hosted Ubuntu/Windows CI for the CAJ6 changes remains required after review/commit. Owner acceptance is still required for independent Ubuntu agent execution and service restart, live build dashboard, authorized JSON/SARIF downloads, unauthorized direct URL denial, controller restart persistence, and report deletion/retention. Configure a private vulnerability reporting contact before release. Recheck dependency advisories against the final signed artifact. See [`threat-model.md`](threat-model.md) for classified threats and [`secure-deployment.md`](secure-deployment.md) for operator guidance.
