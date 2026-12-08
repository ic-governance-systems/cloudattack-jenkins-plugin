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

The CAJ5 source passed a full local Windows `mvn -B clean verify` on 2026-12-08, including the real-engine and new lifecycle/concurrency tests. The new CAJ5 test set has not yet run in hosted CI on Linux and Windows; that matrix rerun is pending a reviewed commit. There is also no independently deployed Linux Jenkins agent evidence yet.

No plugin qualification claim is made for macOS, ARM, other operating systems, or other CPU architectures. Agent and controller service upgrades, arbitrary third-party launchers, and network filesystems are not covered by the current matrix.

## Evidence matrix after local Windows qualification

| Scenario | Status | Evidence and limit |
| --- | --- | --- |
| Windows agent execution | PASS | Prior hosted Windows Harness evidence, the CAJ5 local Windows Harness run, and owner-supplied real v1.1.0 execution from `cloudattack-agent-01`. Harness and live-agent evidence are distinct. |
| Linux agent execution | PASS baseline / GAP CAJ5 rerun | The previous hosted Ubuntu Harness run exercised Remoting on Linux. The new CAJ5 tests still need the hosted Ubuntu rerun; an independently deployed Linux Jenkins agent also needs owner qualification. |
| Real CloudAttack engine | PASS on local Windows / GAP hosted rerun | The local Windows Harness ran the pinned v1.1.0 engine against real IAM and Terraform fixtures. The CAJ5 Linux/Windows hosted rerun remains pending. Synthetic fixtures are adapter tests only. |
| Controller execution rejection | PASS | Existing builder Harness test and owner-supplied controller-rejection demonstration. |
| Executable version and SHA-256 identity | PASS baseline / GAP Linux CAJ5 case | Existing tests cover missing, mismatched and unexpected executable identity. The new non-executable-permission case runs only on Linux and awaits the hosted Ubuntu rerun. |
| Trusted baseline and exception verification | PASS | Existing tests cover pinning, tampering, missing files, misbinding and real-engine exception behavior. Trusted directory permissions and the verification/open race remain deployment requirements. |
| Normal termination | PASS | Successful pinned-engine and Harness scans complete through Jenkins Launcher. |
| Timeout | PASS | Existing process-timeout test verifies failure and process cancellation. |
| Owner abort / interruption at startup | PASS | Existing Harness interrupts during version-process startup and expects an aborted build with no scan assessment. |
| Interruption during scanner execution | PASS on local Windows | CAJ5 Harness waits for a scanner marker, aborts the build and verifies no completed assessment is stored; hosted Linux/Windows rerun pending. |
| Agent disconnect during execution | PASS on local Windows / LIMITATION | CAJ5 Harness disconnects and reconnects Remoting during a scanner run, checks that the result is either a complete valid report or fails closed, then runs a later build. A real unreachable agent may leave an OS child process alive until it exits; remote kill cannot be guaranteed without a live channel. Hosted rerun pending. |
| Agent recovery | PASS on local Windows / GAP live restart | Harness channel reconnect and a subsequent build are tested. Restarting an independently deployed agent service remains unverified. |
| Concurrent scans | PASS on local Windows / GAP hosted rerun | Harness runs two builds simultaneously on one two-executor agent and another on a second agent, with report-only and blocking policies, and verifies distinct report-to-build associations. Hosted rerun pending. |
| Multiple steps in one build | PASS on local Windows / GAP hosted rerun | CAJ5 Harness runs two differently typed CloudAttack steps and verifies both reports remain attached to the same build. Hosted rerun pending. |
| Filesystem paths | PASS on local Windows / GAP Linux rerun | Existing tests cover missing input, workspace escapes and links. CAJ5 runs the pinned engine against a read-only Terraform plan under nested space-containing and Unicode path components. Network filesystems and all filesystem implementations are not qualified. |
| Non-executable scanner permission | GAP — hosted Linux rerun | A new Linux-only Harness case verifies a readable but non-executable file is rejected before process launch. It was not exercised by the local Windows run; Windows ACL edge cases are not exhaustive. |
| Controller restart | PASS | Existing Harness tests save/reload global and job configuration and reload persisted build reports after a controller restart. |
| Agent process restart | GAP | The new Harness test exercises channel disconnect/reconnect, not an independently installed agent service restart. |
| Report persistence and retention | PASS | Existing reporting Harness verifies build report persistence after restart and removal with build deletion/retention. No live owner acceptance is claimed for these behaviors. |
| Temporary directory failure / low-disk behavior | LIMITATION | Failures are designed to fail closed, but no dedicated cross-platform fault-injection test covers every agent temp-directory or disk-exhaustion condition. |

## CAJ5 local Windows qualification (2026-12-08)

The pinned engine source revision is `5862f5a61ca865170a2fca8566a32d114ba90e97`. The locally compiled CLI reported CloudAttack Community `1.1.0` with that exact revision and build identity `integration-test`; the CLI was stored in the OS temporary directory outside Maven `target`. The real-engine Harness covered safe Terraform (complete, zero findings), a strict blocked Terraform plan, incomplete analysis, malformed input, and the existing strict IAM exception cases.

`mvn -B clean verify` completed successfully in an isolated checkout on Windows. Surefire reported 51 tests: 50 passed, zero failures/errors, and one pre-existing optional skip (`InjectedTest.testProperties(URL)[1]`, because no injected properties file exists). All 19 executor tests and all 3 reporting Harness tests ran without skips. The existing engine fixture and workspace-relative path regressions also executed. The Surefire guard passed with the new 19-test executor requirement; SpotBugs reported zero findings; Spotless passed. The concurrent test was separately rerun and passed with two simultaneous builds on one two-executor agent and a second agent.

No production Java implementation or workflow was changed for CAJ5; corrections were limited to deterministic Harness setup, assertions matching persisted status values, fixture reconnect handling, qualification documentation, test-only pinned fixtures and the Surefire guard. The full CAJ5 hosted Linux/Windows workflow remains to be run after commit. No independent live Linux agent or agent-service restart has been qualified.

The HPI is plugin version `0.1.0-SNAPSHOT`, size 100,760 bytes, SHA-256 `1345FB72E74AD0F8D44CE6A6FA9FFC538293807747D0EEFAE13651AC6CD068E7`. Its manifest build string is `private-12/08/2026 18:02-Chaid`; repository `HEAD` is the accepted CAJ4 base `a9992ecd513d50e12a7a182162275bf4ba1f3418`, while the CAJ5 source changes remain uncommitted. The HPI includes the build/project dashboard actions and Jelly resources, has only the existing `structs:362.va_b_695ef4fdf9` plugin dependency, and contains no CloudAttack scanner binary or engine source.

## Supported setup and engine requirements

- Jenkins baseline: 2.568.3 or newer; plugin build/CI uses Java 21.
- Provision a CloudAttack Community v1.1.0 executable manually on each eligible agent. The plugin does not download or bundle it.
- Configure an absolute agent executable path, expected version, administrator-verified SHA-256 and bounded timeout in **Manage Jenkins > Tools**. Use agent-specific tool locations when paths differ.
- Protect the executable and trusted baseline/exception directories with OS permissions that prevent job identities from writing them.
- Configure a dedicated agent label, workspace and resource limits for security-sensitive scans. Avoid sharing a trusted scanner agent with untrusted jobs.
- Inputs are workspace-relative AWS IAM role inventory JSON or Terraform plan JSON. IAM JSON must include `RoleDetailList` or `Roles`; standalone IAM policy documents are rejected.
- No guarantee is made that an agent-side child process is terminated if the agent is unreachable. Once connectivity returns, failed/incomplete builds remain failed; interrupted scans do not resume automatically.

## Consolidated owner qualification

Perform this once in an isolated Jenkins test environment with synthetic project data. Do not use employer data or production infrastructure.

### 1. Add an independent Linux agent

Provision a disposable Ubuntu x86-64 VM with Java 21 and a dedicated OS account. Install the CloudAttack Community v1.1.0 Linux executable in an administrator-owned directory, verify its version and SHA-256, and ensure the Jenkins agent account can execute it but cannot replace it. In Jenkins, create a permanent node such as `cloudattack-linux-qa`, give it one executor and a label such as `cloudattack-linux-qa`, and connect it using the site's normal SSH or inbound-agent mechanism. Keep its Remoting secret in Jenkins' protected credential/configuration flow; never paste it into job logs or source files.

Under **Manage Jenkins > Tools**, add a CLI installation for the Linux path with expected version `1.1.0`, the verified digest and a 120-second timeout. Configure agent-specific locations if the same installation name is used across operating systems. Add or select administrator-managed report-only and strict policies; configure strict as `all`, minimum severity `LOW`, incomplete analysis `block`. Keep any baseline/exception files outside the workspace and pin their SHA-256 values.

### 2. Run the Linux acceptance matrix once

Create one disposable Freestyle job restricted to `cloudattack-linux-qa`. Select the trusted installation and run `examples/terraform/safe-plan.json` in report-only mode (complete assessment, zero findings, SUCCESS), `src/test/resources/io/jenkins/plugins/cloudattack/real-engine-terraform-trust-plan.json` under strict mode (complete blocked assessment, FAILURE), `examples/terraform/incomplete-analysis-plan.json` under strict mode (incomplete analysis, FAILURE), and `src/test/resources/io/jenkins/plugins/cloudattack/real-engine-terraform-malformed-plan.json` (scanner/input error, FAILURE). The two test-only engine fixtures are pinned to the v1.1.0 source and their SHA-256 values are recorded in `src/test/resources/io/jenkins/plugins/cloudattack/real-engine-terraform-fixtures.origin`. Do not expose real infrastructure or credentials.

The Jenkins Harness already provides deterministic concurrency coverage with a bounded file barrier: two policy-distinct jobs run simultaneously on one two-executor agent and another runs on a second agent. In the owner session, if desired, trigger separate synthetic-input jobs on available agents and verify each report remains attached to its own build; do not treat a non-overlapping live run as evidence of concurrency. Exercise a normal Jenkins abort, an agent disconnect/reconnect in the disposable test environment, and a subsequent successful scan. Do not interpret agent disconnection as proof that an unreachable OS process was killed.

### 3. Complete the remaining CAJ4 owner checks

Use the same report-bearing builds to perform the direct build page, authorized JSON/SARIF download, unauthorized direct-URL, controller-restart and retention checks listed above. Confirm the project-level view still looks as accepted. No repeated CAJ2/CAJ3 runtime policy demonstrations are required.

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

