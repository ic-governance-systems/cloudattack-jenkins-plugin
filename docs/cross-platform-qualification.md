# CAJ5 cross-platform and remote-agent qualification

## CAJ4 formal closeout

CAJ4 is complete. The owner supplied the signed implementation commit `a9992ecd513d50e12a7a182162275bf4ba1f3418` and hosted workflow run `47903829601`; the Ubuntu and Windows matrix jobs passed for that commit. The qualified plugin remains separate from the Community engine. The owner accepted the corrected project dashboard appearance.

Automated reporting qualification and owner live acceptance are separate. The Jenkins Harness covers build and project report rendering, export generation, authorization checks, report persistence and retention. The owner has not supplied live acceptance evidence for the individual build report, JSON/SARIF downloads, or direct-URL authorization. Those checks remain open; this roadmap does not treat Harness coverage as owner acceptance.

### Remaining CAJ4 owner checks

Use the local test controller and synthetic inputs only:

1. Install the HPI qualified from the accepted source and create one complete report-bearing build plus one blocked or failed report-bearing build.
2. Open each build from its sidebar link and by direct report URL. Check findings, remediation, gate status and failure-state rendering.
3. Download the redacted JSON and SARIF reports as a user with `Item.READ`. Check content types, filenames, finding counts and that no input evidence, filesystem paths, credentials or unredacted infrastructure values appear.
4. Repeat direct report and export URLs as an anonymous or otherwise unauthorized user without `Item.READ`; each request must be denied.
5. Restart the test controller and confirm the build reports reload. Delete a disposable build or apply retention and confirm its report is removed with it.
6. Recheck the project page. The owner has accepted its appearance; this step can be a quick regression check while doing the other checks.

These checks do not require repeating accepted CAJ2/CAJ3 scanner demonstrations.

## Qualification boundary

The CI workflow pins CloudAttack Community source revision `5862f5a61ca865170a2fca8566a32d114ba90e97`, builds the v1.1.0 CLI on Ubuntu and Windows outside Maven `target`, and runs it through a Jenkins Test Harness remote `DumbSlave` on each host OS. This exercises the Jenkins Remoting/Launcher path. The Harness agent process is hosted on the same CI machine as the controller; it is not an independently provisioned machine. The owner supplied live scanner evidence from the Windows agent `cloudattack-agent-01`.

The signed CAJ5 source passed hosted Linux and Windows qualification in run `48145307201` for commit `8247db43bcae1c0afa7e1d6d1b8c576187cdce42`. Both matrix jobs passed and uploaded HPI and Surefire artifacts. That run qualifies the committed CAJ5 baseline; it does not qualify later CAJ6 working-tree changes. There is still no independently deployed Linux Jenkins agent evidence.

No plugin qualification claim is made for macOS, ARM, other operating systems, or other CPU architectures. Agent and controller service upgrades, arbitrary third-party launchers, and network filesystems are not covered by the current matrix.

## Evidence matrix after local Windows qualification

| Scenario | Status | Evidence and limit |
| --- | --- | --- |
| Windows agent execution | PASS | Prior hosted Windows Harness evidence, the CAJ5 local Windows Harness run, and owner-supplied real v1.1.0 execution from `cloudattack-agent-01`. Harness and live-agent evidence are distinct. |
| Linux agent execution | PASS hosted Harness / GAP independent agent | Hosted CAJ5 Ubuntu Harness exercised Remoting on Linux; run `48145307201` passed. An independently deployed Linux Jenkins agent still needs owner qualification. |
| Real CloudAttack engine | PASS hosted Linux and Windows Harness | Hosted CAJ5 matrix built pinned Community v1.1.0 and ran it against real-engine fixtures through Jenkins Harness remote launch. Independent live Linux execution remains an owner check. Synthetic fixtures are adapter tests only. |
| Controller execution rejection | PASS | Existing builder Harness test and owner-supplied controller-rejection demonstration. |
| Executable version and SHA-256 identity | PASS hosted Linux and Windows | Existing tests cover missing, mismatched and unexpected executable identity; hosted matrix includes the Linux non-executable-permission rejection case. |
| Trusted baseline and exception verification | PASS | Existing tests cover pinning, tampering, missing files, misbinding and real-engine exception behavior. Trusted directory permissions and the verification/open race remain deployment requirements. |
| Normal termination | PASS | Successful pinned-engine and Harness scans complete through Jenkins Launcher. |
| Timeout | PASS | Existing process-timeout test verifies failure and process cancellation. |
| Owner abort / interruption at startup | PASS | Existing Harness interrupts during version-process startup and expects an aborted build with no scan assessment. |
| Interruption during scanner execution | PASS hosted Linux and Windows | CAJ5 Harness waits for a scanner marker, aborts the build and verifies no completed assessment is stored. |
| Agent disconnect during execution | PASS hosted Linux and Windows / LIMITATION | CAJ5 Harness disconnects and reconnects Remoting during a scanner run, checks that the result is either a complete valid report or fails closed, then runs a later build. A real unreachable agent may leave an OS child process alive until it exits; remote kill cannot be guaranteed without a live channel. |
| Agent recovery | PASS on local Windows / GAP live restart | Harness channel reconnect and a subsequent build are tested. Restarting an independently deployed agent service remains unverified. |
| Concurrent scans | PASS hosted Linux and Windows | Harness runs two builds simultaneously on one two-executor agent and another on a second agent, with report-only and blocking policies, and verifies distinct report-to-build associations. |
| Multiple steps in one build | PASS hosted Linux and Windows | CAJ5 Harness runs two differently typed CloudAttack steps and verifies both reports remain attached to the same build. |
| Filesystem paths | PASS hosted Linux and Windows | Existing tests cover missing input, workspace escapes and links. CAJ5 runs the pinned engine against a read-only Terraform plan under nested space-containing and Unicode path components. Network filesystems and all filesystem implementations are not qualified. |
| Non-executable scanner permission | PASS hosted Linux / LIMITATION | Linux Harness verifies a readable but non-executable file is rejected before process launch. Windows ACL edge cases are not exhaustive. |
| Controller restart | PASS | Existing Harness tests save/reload global and job configuration and reload persisted build reports after a controller restart. |
| Agent process restart | GAP | The new Harness test exercises channel disconnect/reconnect, not an independently installed agent service restart. |
| Report persistence and retention | PASS | Existing reporting Harness verifies build report persistence after restart and removal with build deletion/retention. No live owner acceptance is claimed for these behaviors. |
| Temporary directory failure / low-disk behavior | LIMITATION | Failures are designed to fail closed, but no dedicated cross-platform fault-injection test covers every agent temp-directory or disk-exhaustion condition. |

## CAJ5 local and hosted qualification (2026-12-08)

The pinned engine source revision is `5862f5a61ca865170a2fca8566a32d114ba90e97`. The locally compiled CLI reported CloudAttack Community `1.1.0` with that exact revision and build identity `integration-test`; the CLI was stored in the OS temporary directory outside Maven `target`. The real-engine Harness covered safe Terraform (complete, zero findings), a strict blocked Terraform plan, incomplete analysis, malformed input, and the existing strict IAM exception cases.

`mvn -B clean verify` completed successfully in an isolated checkout on Windows. Surefire reported 51 tests: 50 passed, zero failures/errors, and one pre-existing optional skip (`InjectedTest.testProperties(URL)[1]`, because no injected properties file exists). All 19 executor tests and all 3 reporting Harness tests ran without skips. The existing engine fixture and workspace-relative path regressions also executed. The Surefire guard passed with the new 19-test executor requirement; SpotBugs reported zero findings; Spotless passed. The concurrent test was separately rerun and passed with two simultaneous builds on one two-executor agent and a second agent.

No production Java implementation or workflow was changed for CAJ5; corrections were limited to deterministic Harness setup, assertions matching persisted status values, fixture reconnect handling, qualification documentation, test-only pinned fixtures and the Surefire guard. Hosted run `48145307201` passed both Linux and Windows jobs for signed commit `8247db43bcae1c0afa7e1d6d1b8c576187cdce42`; uploaded HPI and test-report artifacts were available and unexpired. Artifact contents were not locally inspected. No independent live Linux agent or agent-service restart has been qualified.

The HPI is plugin version `0.1.0-SNAPSHOT`, size 100,760 bytes, SHA-256 `1345FB72E74AD0F8D44CE6A6FA9FFC538293807747D0EEFAE13651AC6CD068E7`. Its manifest build string is `private-12/08/2026 18:02-Chaid`; repository `HEAD` is the accepted CAJ4 base `a9992ecd513d50e12a7a182162275bf4ba1f3418`, while the CAJ5 source changes remain uncommitted. The HPI includes the build/project dashboard actions and Jelly resources, has only the existing `structs:362.va_b_695ef4fdf9` plugin dependency, and contains no CloudAttack scanner binary or engine source.

## Supported setup and engine requirements

- Jenkins baseline: 2.580.3 or newer; plugin build/CI uses Java 21.
- Provision a CloudAttack Community v1.1.0 executable manually on each eligible agent. The plugin does not download or bundle it.
- Configure an absolute agent executable path, expected version, administrator-verified SHA-256 and bounded timeout in **Manage Jenkins > Tools**. Use agent-specific tool locations when paths differ.
- Protect the executable and trusted baseline/exception directories with OS permissions that prevent job identities from writing them.
- Configure a dedicated agent label, workspace and resource limits for security-sensitive scans. Avoid sharing a trusted scanner agent with untrusted jobs.
- Inputs are workspace-relative AWS IAM role inventory JSON or Terraform plan JSON. IAM JSON must include `RoleDetailList` or `Roles`; standalone IAM policy documents are rejected.
- No guarantee is made that an agent-side child process is terminated if the agent is unreachable. Once connectivity returns, failed/incomplete builds remain failed; interrupted scans do not resume automatically.

## Consolidated owner qualification (CAJ4–CAJ7)

Perform this once in an isolated personal Jenkins test environment with synthetic project data. Do not use employer data or production infrastructure. Use an owner-approved candidate only after the CAJ7 source is signed and the manual Ubuntu/Windows candidate workflow succeeds. CAJ6 Harness qualification is complete; this procedure is live owner acceptance, not a request to repeat completed CAJ2/CAJ3 demonstrations.

### 1. Add an independent Linux agent

Provision a disposable Ubuntu x86-64 VM with Java 21 and a dedicated OS account. Install the CloudAttack Community v1.1.0 Linux executable in an administrator-owned directory, verify its version and SHA-256, and ensure the Jenkins agent account can execute it but cannot replace it. In Jenkins, create a permanent node such as `cloudattack-linux-qa`, give it one executor and a label such as `cloudattack-linux-qa`, and connect it using the site's normal SSH or inbound-agent mechanism. Keep its Remoting secret in Jenkins' protected credential/configuration flow; never paste it into job logs or source files.

Under **Manage Jenkins > Tools**, add a CLI installation for the Linux path with expected version `1.1.0`, the verified digest and a 120-second timeout. Configure agent-specific locations if the same installation name is used across operating systems. Add or select administrator-managed report-only and strict policies; configure strict as `all`, minimum severity `LOW`, incomplete analysis `block`. Keep any baseline/exception files outside the workspace and pin their SHA-256 values. Do not bind credentials to the scan job; verify executable and trusted policy directories are writable only by administrators and readable by the agent service account.

### 2. Run the Linux acceptance matrix once

Create one disposable Freestyle job restricted to `cloudattack-linux-qa`. Select the trusted installation and run `examples/terraform/safe-plan.json` in report-only mode (complete assessment, zero findings, SUCCESS), `src/test/resources/io/jenkins/plugins/cloudattack/real-engine-terraform-trust-plan.json` under strict mode (complete blocked assessment, FAILURE), `examples/terraform/incomplete-analysis-plan.json` under strict mode (incomplete analysis, FAILURE), and `src/test/resources/io/jenkins/plugins/cloudattack/real-engine-terraform-malformed-plan.json` (scanner/input error, FAILURE). The two test-only engine fixtures are pinned to the v1.1.0 source and their SHA-256 values are recorded in `src/test/resources/io/jenkins/plugins/cloudattack/real-engine-terraform-fixtures.origin`. Do not expose real infrastructure or credentials.

The Jenkins Harness already provides deterministic concurrency coverage with a bounded file barrier: two policy-distinct jobs run simultaneously on one two-executor agent and another runs on a second agent. In the owner session, if desired, trigger separate synthetic-input jobs on available agents and verify each report remains attached to its own build; do not treat a non-overlapping live run as evidence of concurrency. Exercise a normal Jenkins abort, an agent disconnect/reconnect in the disposable test environment, and a subsequent successful scan. Do not interpret agent disconnection as proof that an unreachable OS process was killed.

### 3. Restart the independent agent service

On the Ubuntu VM, use the actual service unit configured for the agent. For a unit named `jenkins-agent`, run `sudo systemctl restart jenkins-agent` followed by `sudo systemctl is-active --quiet jenkins-agent && echo active`. If the agent was launched interactively instead of by systemd, stop and start it using that documented launch command. Confirm Jenkins shows `cloudattack-linux-qa` connected, then run the safe-plan scan again and require a complete report and SUCCESS. Retain the OS/architecture, service restart timestamp and subsequent build link; do not retain the Remoting secret or agent command line if it contains credentials.

### 4. Complete the remaining CAJ4 owner checks

Use the same report-bearing builds to perform the direct build page, authorized JSON/SARIF download, unauthorized direct-URL, controller-restart and retention checks listed above. Confirm the project-level view still looks as accepted. No repeated CAJ2/CAJ3 runtime policy demonstrations are required.

### 5. Complete CAJ6 deployment checks

Install the CAJ6-qualified plugin on the disposable controller running Jenkins 2.580.3 or newer, and confirm the Java 21 baseline used for qualification. Confirm the agent-reported CLI version, pinned engine revision and locally verified SHA-256 before running the Linux matrix. Inspect only synthetic scan reports and verify no test token, credential, raw input or agent path appears in console output, persisted reports or downloads. Confirm the private vulnerability-reporting route is configured before any public release; `SECURITY.md` intentionally does not invent a contact address or response SLA. After CAJ4 report checks, restart the controller, confirm report reload, delete a disposable build, and verify its report disappears under deletion/retention.

### 6. Complete CAJ7 distribution and upgrade checks

Use the exact Ubuntu candidate HPI only after the release-candidate workflow succeeds for the signed source commit on both Ubuntu and Windows. Download the HPI, `SHA256SUMS`, SBOM and provenance from that same workflow run. Follow [`installation.md`](installation.md) and [`artifact-verification.md`](artifact-verification.md): verify the checksum and GitHub attestation, install any dependency listed in the exact candidate HPI manifest, then install through **Manage Jenkins > Plugins > Advanced** into a fresh Jenkins 2.580.3 / Java 21 home. Confirm the displayed CloudAttack Security version and Tools/build-step availability. The local `0.1.0-rc.1` HPI recorded elsewhere is not an approved distribution artifact.

For upgrade compatibility, create a second disposable Jenkins home from a synthetic copy of the development configuration. Back it up before changing core or plugin. Upgrade that copy to Jenkins 2.580.3 and the candidate HPI; verify the CLI and policy installations, saved Freestyle selections, old builds without reports, and any persisted report actions. Run one safe scan after upgrade. If any rollback path is needed, restore the verified backup instead of assuming that downgrading core or plugin is safe. Confirm the declared minimum by checking that a Jenkins version below 2.580.3 rejects the plugin; do not infer behavior for every newer Jenkins version.

Before release approval, verify in repository settings that private vulnerability reporting is enabled or an approved private contact is published, dependency alerts/updates are configured, and immutable releases are enabled. Check available secret-scanning and push-protection controls without assuming they are enabled. Review and accept the residual risks in [`threat-model.md`](threat-model.md) and [`secure-deployment.md`](secure-deployment.md), including job Configure policy/step changes, trusted-directory ownership, file check/use races, inherited environment, heuristic redaction and unreachable-agent process termination. Do not create a tag, GitHub Release or Update Center submission as part of this acceptance session.

Record node OS/architecture, agent launch mechanism, engine version/build revision, installation digest, build numbers and outcomes. Redact secrets, agent connection details and infrastructure data from any evidence shared outside the test controller.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `controller-rejected` | Assign the job to a connected agent label and confirm the build actually runs on that node. |
| `trusted-executable-verification-failed` | Check the absolute path and OS execute permission on the assigned agent. |
| `executable-identity-mismatch` | Recompute SHA-256 on the agent and compare with the administrator-configured digest. |
| `input-validation-failed` | Confirm the input is a regular workspace file, inside the workspace, and not a link escape. |
| Timeout | Check agent CPU, configured timeout and engine runtime. The build fails closed. |
| Agent lost during scan | Restore the agent channel and inspect the failed build report. The plugin cannot promise termination of a process on an unreachable host. |
| Linux works in CI but not on an installed host | Confirm the Linux executable, Java/Remoting version, trusted directory permissions and node-specific tool location; the hosted Harness is not a substitute for a live Linux acceptance run. |

## CAJ6 security boundaries

The qualified Jenkins core minimum is 2.580.3 LTS, selected after review of the 2026-10-28 core advisory. The scanner process inherits agent/build environment variables, so credential bindings should be absent from scan jobs. Harness tests establish Remoting and parser behavior; they do not prove process cleanup after an agent host becomes unreachable or qualify a separately deployed Ubuntu agent service. See [`threat-model.md`](threat-model.md) for the security assessment and this document's consolidated owner procedure for pending live checks.

