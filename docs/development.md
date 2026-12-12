# Development

## Toolchain and compatibility

- Minimum Jenkins baseline: 2.580.3 LTS.
- Development and compilation Java: 21.
- Runtime Java: 21 or 25 for controller and agent on this Jenkins baseline.
- Maven: 3.9.6 or newer; the development environment has Maven 3.9.9.
- Jenkins plugin parent: `org.jenkins-ci.plugins:plugin:6.2250.va_d01d559a_209`.
- Jenkins dependency BOM: `io.jenkins.tools.bom:bom-2.580.x:7499.v83b_a_de8d2a_25`.
- Initial engine integration: separately distributed CloudAttack Community v1.1.0.

The Jenkins LTS, parent and BOM are pinned together. The plugin artifact ID `cloudattack` was checked against the official Jenkins Update Center index on 2026-12-05; check again before hosting review. No engine dependencies or binaries are in the project. The POM uses Jenkins CD's `999999-SNAPSHOT` development version and the incrementals extension; the historical candidate workflow sets its approved `0.1.0-rc.N` version explicitly.

## Build and qualification

Use Java 21 and run:

```text
mvn -B clean verify "-Dcloudattack.test.engine=<absolute-path-to-v1.1.0-cli>"
```

The engine path is required for the real v1.1.0 integration regression. The CI workflow checks out the read-only Community v1.1.0 source tag, builds a platform CLI into the runner's temporary directory, and supplies that path to Maven. For a local run, set the property to a separately verified v1.1.0 CLI. This must compile production and test code, execute unit and Jenkins Test Harness tests, run parent-managed static checks, and package `target/cloudattack.hpi`. Do not skip test, SpotBugs, or Spotless checks for qualification.

The Windows executor fixtures use a Java-only synthetic scanner packaged as a native app image by the JDK's `jpackage` on the Jenkins test agent; Linux uses an executable synthetic fixture. These cover adapter behavior without standing in for the real-engine regression, which invokes the pinned v1.1.0 CLI directly and through the Jenkins builder. CI runs the full command on `ubuntu-latest` and `windows-latest`. The fail-closed Surefire guard requires all 19 `LauncherEngineExecutorTest` cases, including the pinned real-engine and CAJ5 remoting cases, and all 3 `CloudAttackReportingHarnessTest` cases to execute without skips. The reporting Harness opens actual Jenkins build and project report URLs, exercises filtering, exports and authorization, and checks controller restart persistence and build deletion.

Development uses Jenkins CD's changelist-only version. The POM defaults to `999999-SNAPSHOT`; official Jenkins release builds use the incrementals extension to generate `<commit-count>.v<commit-id>` versions. The historical candidate workflow explicitly sets `-Dchangelist=0.1.0-rc.1` (or its validated final-candidate version), the source commit timestamp and full source SHA. Run `mvn -B help:evaluate -Dexpression=project.version -q -DforceStdout` for the development version, and add `-Dchangelist=0.1.0-rc.1` to inspect a historical candidate. See [`release-process.md`](release-process.md).

The official Jenkins `buildPlugin` shared pipeline currently has no per-agent setup hook for checking out and compiling this separately maintained pinned Go engine before the Maven tests. The real-engine tests therefore remain fail-closed when `cloudattack.test.engine` is absent; do not convert them to optional skips. GitHub Actions continues to provision the exact read-only engine source and executable on both OS runners. Coordinate with Jenkins infrastructure maintainers before expecting the official pipeline to pass those engine-dependent tests.

The reporting Harness uses only synthetic inputs and scanner fixtures except for the existing pinned real-engine integration regression. It does not require or alter the retained owner Jenkins home. Report action data is serialized with the Jenkins build; use the Harness restart/delete tests when changing action persistence or report lifecycle code. The project dashboard history limit is 30; do not add an indexer or unbounded history walk.

## Windows local Jenkins and agent demonstration

The owner-provided CAJ1 demonstration and all six CAJ2 runtime acceptance cases are recorded in [`roadmap.md`](roadmap.md) and should not be repeated. The owner reports the v1.1.0 executable provenance was verified and it ran on `cloudattack-agent-01`. The example inputs remain available for future jobs. Functional testing with an agent on the same laptop is not production isolation.

1. Use a separate checkout and a new temporary Jenkins home. In PowerShell from the plugin checkout, start the HPI development controller on loopback:

   ```powershell
   $env:JAVA_HOME = 'C:\Program Files\Microsoft\jdk-21.0.13.103-hotspot'
   $env:Path = "$env:JAVA_HOME\bin;$env:Path"
   $caj2JenkinsHome = Join-Path $env:TEMP ("cloudattack-caj2-" + [guid]::NewGuid().ToString('N'))
   mvn -B hpi:run "-DjenkinsHome=$caj2JenkinsHome" -DdefaultHost=127.0.0.1 -DdefaultPort=8180 -Djenkins.install.runSetupWizard=true
   ```

   Confirm the listener is exactly `127.0.0.1:8180`; finish setup with a local administrator account and keep authentication enabled. `hpi:run` serves `http://127.0.0.1:8180/jenkins/`. Stop if it binds to a wildcard or public interface.
2. In **Manage Jenkins > Nodes**, configure **Built-In Node** with **0 executors**. Add a permanent inbound agent named `cloudattack-caj2-agent`, set its remote root to a dedicated directory such as `C:\JenkinsAgents\cloudattack-caj2`, and give it one executor and a unique label. Keep the agent root outside the repository and workspace.
3. On the laptop, create that private agent directory, download the agent JAR from the local controller, and start the agent in a private PowerShell window. Use the exact command displayed by the node page; its shape is:

   ```powershell
   $agentRoot = 'C:\JenkinsAgents\cloudattack-caj2'
   Invoke-WebRequest -Uri 'http://127.0.0.1:8180/jenkins/jnlpJars/agent.jar' -OutFile (Join-Path $agentRoot 'agent.jar')
   java -jar (Join-Path $agentRoot 'agent.jar') -url 'http://127.0.0.1:8180/jenkins/' -secret '<node-secret>' -name 'cloudattack-caj2-agent' -webSocket -workDir $agentRoot
   ```

   Paste the node secret only in that private local terminal. Do not save it in the repository, a job, console output, screenshot, or recording. The controller and agent must remain local for this demonstration.
4. For a new isolated environment, obtain the official Windows AMD64 CloudAttack Community v1.1.0 release package through the owner-controlled process. Verify the published SHA-256 and review available provenance/build identity before execution. The owner reports this was completed for the accepted runtime demonstration; do not substitute a fixture or an unverified download.
5. Stage the verified `cloudattack.exe` in a non-workspace administrator-controlled directory on the agent, for example `C:\ProgramData\CloudAttack\1.1.0\cloudattack.exe`. From a private PowerShell window, verify the release digest and version:

   ```powershell
   $enginePath = 'C:\ProgramData\CloudAttack\1.1.0\cloudattack.exe'
   $expectedReleaseSha256 = '<exact SHA-256 from the verified v1.1.0 release metadata>'
   $actualSha256 = (Get-FileHash -LiteralPath $enginePath -Algorithm SHA256).Hash
   if ($actualSha256 -ne $expectedReleaseSha256) { throw 'CloudAttack release checksum mismatch.' }
   & $enginePath version
   if ($LASTEXITCODE -ne 0) { throw 'CloudAttack version command failed.' }
   ```

   Keep the executable directory writable only by administrators; the agent service account needs read/execute access. The executable SHA is an identity check, not protection from an actor who can replace both the binary and its trusted directory contents.
6. In **Manage Jenkins > Tools > CloudAttack Community CLI**, add an installation such as `community-v1.1.0`, with the literal agent executable path, expected version `1.1.0`, verified SHA-256, and timeout. Use **Node Tool Locations** only if that agent needs a different administrator-managed path.
7. Optionally add a **CloudAttack Security Policy** installation under **Manage Jenkins > Tools**, then create a Freestyle job restricted to the separate agent. Add **CloudAttack Security**, select the administrator installation and policy (or built-in defaults), choose AWS IAM role inventory JSON or Terraform plan JSON, and enter only a workspace-relative input. IAM input must contain a top-level `RoleDetailList` or `Roles` array; standalone IAM policy documents are unsupported. Use synthetic IAM data or a Terraform plan JSON generated from synthetic infrastructure. Do not use cloud credentials, customer data, or real plans.
8. Review the sanitized build result: execution, engine version, analysis completeness, finding count, selected policy, gate decision, and exit code. Do not print or archive raw inputs or full reports. Incomplete analysis blocks by default; a selected administrator policy can explicitly allow it to be reported, but malformed input, checksum/version mismatch, policy errors, blocked gates, and timeouts still fail the build.
9. Stop the agent, then stop the HPI controller with Ctrl+C. Keep the temporary Jenkins home, node secret, agent work directory, and synthetic inputs out of Git.

The original CAJ1 quickstart demonstration did not execute a real v1.1.0 scan. The pinned real engine was later exercised by CAJ3, CAJ4 and CAJ5 Jenkins Harness integration suites; accepted owner runtime demonstrations were not repeated. CAJ2 and CAJ3 hosted acceptance are recorded in `docs/roadmap.md`; CAJ4 hosted closeout and outstanding live report checks are recorded there, and CAJ5 local qualification is summarized in `cross-platform-qualification.md`.

## CAJ1 closeout evidence

Owner-provided `mvn -B clean verify` on Java 21 reported `BUILD SUCCESS`. Surefire reported 13 tests total: 12 passed, 1 skipped, zero failures and zero errors. The skipped case was `InjectedTest.testProperties(URL)[1]`, with the recorded assumption `No properties file found - skipping test`. The Jenkins job configuration round-trip test passed.

Owner-reported HPI: `target/cloudattack.hpi`, 16,312 bytes, SHA-256 `FA6A06B147E11F43E977FFEFC5984A749EBBC5150D4139346D63BEAD295A4236`. It was inspected for plugin ID `cloudattack`, version `0.1.0-SNAPSHOT`, minimum Jenkins `2.568.3`, MIT metadata, dependency metadata, Jelly/help resources and absence of an engine binary. Its embedded `cloudattack.jar` contained plugin code/resources and MIT `META-INF/LICENSE`/`META-INF/NOTICE` entries only.

Owner-provided live evidence: Jenkins started; CloudAttack Security loaded and enabled; the native Freestyle step and Jelly configuration appeared; empty input validation worked; configuration persisted; and the step failed with an explicit unavailable/no-scan message. This satisfies the CAJ1 demonstration and is not a CAJ2 scan.

CAJ1 commit: `91a42e6` (`feat(plugin): establish native CloudAttack Jenkins plugin foundation`). It must remain a distinct milestone commit.

After correcting the inherited SCM metadata, an artifact-only package with tests skipped produced a 16,375-byte HPI with SHA-256 `4BE847D67C9BDD041424A75754263079B564A8F6F0E86066BDA0B2147EC56F35`. It is not a current CAJ2 verification result. Do not substitute it or the owner CAJ1 HPI for a newly built and fully verified CAJ2 artifact.

The current CAJ2 source also compiled its 10 production Java files and packaged `target/cloudattack.hpi` with `mvn -B -Dmaven.test.skip=true package`. The resulting artifact is 41,940 bytes with SHA-256 `160EC35AD9C7733212DF725ECF08329882DA32917D068E9EACCE7DA75F79F358`. Tests were skipped, so this is an inspected package artifact, not a qualified CAJ2 release. Its HPI implementation-build metadata identifies the CAJ1 base commit because the CAJ2 changes are uncommitted; retain the Git working tree with it when reviewing.

## CAJ2 Windows qualification (2026-12-06)

The CAJ2 Windows qualification on 2026-12-06 used Windows 11 AMD64, Java 21.0.13.1 and Maven 3.9.9. `mvn -B clean verify` completed successfully from a clean target directory. Surefire reported 24 tests: 23 passed, 0 failed, 0 errors and 1 skipped. All eight then-existing `LauncherEngineExecutorTest` cases ran on the Jenkins Test Harness agent with no skips. `InjectedTest.testProperties(URL)[1]` was the sole skipped test because Jenkins reported `No properties file found - skipping test`. SpotBugs reported zero findings; Spotless passed; HPI packaging passed. CAJ2 hosted Linux/Windows acceptance for the signed final commit is recorded in `roadmap.md`.

Windows executor fixtures are synthetic Java programs packaged by the agent JDK's `jpackage` as a native test app image; Linux executor fixtures retain the shell-script test fixture. The fixture tests cover valid IAM/Terraform invocation, gate block, scanner error, unexpected exit, invalid identity, timeout, cancellation, unsafe input, excessive output, selected policy behavior, workspace-config isolation and pinned policy files. They exercise the production `Launcher` adapter but do not run CloudAttack Community. The CAJ2 historical qualification ran eight executor cases; the CAJ3 branch updates the CI guard to require all eleven.

Earlier CAJ1–CAJ7 HPIs predate CAJ8 and may declare `structs:362.va_b_695ef4fdf9`; the current source removes that redundant dependency because plugin code uses only `@Symbol`, supplied by Jenkins core. The CAJ8 local Maven HPI was 101,130 bytes (SHA-256 `4fd4a8ba4f8f1c4715225df08322f41674989bd8cfde063bf85be35e75df120a`), with an empty/absent `Plugin-Dependencies` manifest entry, CloudAttack dashboard Jelly resources, and no bundled engine. It was built from uncommitted CAJ8 changes while its manifest build identity remained the base checkout SHA, so it is only a local inspection artifact; rebuild the HPI from the committed and hosted-qualified source before distribution. CAJ2 owner runtime evidence and hosted CI acceptance are recorded in `roadmap.md`.

## Recorded development environment

Windows 11 x64; Java 21.0.13 at `C:\Program Files\Microsoft\jdk-21.0.13.103-hotspot` (PATH otherwise selects Zulu 17.0.13); Maven 3.9.9; Git 2.56.0.windows.4; Docker CLI 29.1.1 with no reachable daemon. No system-wide tools were installed. The local CAJ1 owner Jenkins demonstration was accepted from the owner's evidence.

## CAJ4 dashboard owner acceptance

CAJ3's accepted scanner-policy demonstrations remain the behavioral evidence for the unchanged executor. For CAJ4, use those existing Test1-Test5 configurations where suitable to create a small set of **new builds after installing the qualified CAJ4 HPI**; the old builds predate report persistence and will not acquire report actions retroactively. The purpose of those new builds is to verify report presentation and history, not to repeat policy acceptance.

1. In the existing local/test Jenkins environment, open **Manage Jenkins > Plugins > Advanced**, upload `target/cloudattack-caj4-fix1.hpi` in **Deploy Plugin**, deploy it, then manually restart Jenkins. Do not install the unpublished snapshot into production. Jenkins documents this [manual HPI installation flow](https://www.jenkins.io/doc/book/managing/plugins/).
2. Open an existing suitable job and retain its trusted CLI installation, administrator policy, agent restriction and workspace-relative fixture path. Run the safe Terraform plan and confirm a complete zero-finding build gets a **CloudAttack Security** build action.
3. Use an existing suitable finding-producing job to create a complete report with findings. Open the build action and check the severity totals, policy/gate values, finding title, rule, remediation, engine classifications, search, severity filter and page controls. The page must label a blocked build as blocked and must not call it a successful assessment.
4. Where already-configured jobs exist, create representative new builds for a strict gate block, incomplete Terraform analysis, baseline regression, valid exceptions and an expired-exception rejection. Confirm that the first five expose only the validated report or sanitized failure record; the expired-policy error is an error record, never a successful assessment. Reuse accepted CAJ3 configuration and evidence; investigate only a CAJ4 report-display regression.
5. From a build page, download **Download redacted JSON** and **Download SARIF 2.1.0** as an authorized build reader. Check that both contain the safe report summary, no input or path, and no customer data. SARIF intentionally has no fabricated infrastructure locations. Repeat the direct JSON/SARIF URLs as a user without `Item.READ`; Jenkins must deny access without returning report contents.
6. Open the job's **CloudAttack Security** project entry. Check that it separates the newest build, latest scan and most recent complete assessment; reports failed, incomplete and missing scans distinctly; links to the build reports; and only compares builds with matching input type, policy, gate settings and engine version. Treat the most recent complete report as historical if a newer build is missing or failed.
7. Restart Jenkins and reopen the same build report. Confirm its scans and findings remain. If checking retention, delete only a disposable test build through Jenkins and confirm that its attached report disappears with that build; do not delete the accepted CAJ3 evidence jobs/builds.
8. Capture optional browser screenshots of the build report, project history and an authorized export response for the acceptance record. Keep secrets, node credentials, raw inputs and infrastructure evidence out of screenshots.

### CAJ4-FIX1 owner rendering retest

1. In the existing test Jenkins controller, open **Manage Jenkins > Plugins > Advanced**, upload `target/cloudattack-caj4-fix1.hpi` in **Deploy Plugin**, and deploy it.
2. From the Jenkins plugin installation prompt, choose **Restart Jenkins when installation is complete and no jobs are running**. If Jenkins does not show that prompt, use the configured Jenkins service manager to stop and start the controller cleanly; do not reset `JENKINS_HOME`.
3. Wait for the Jenkins home page at `http://localhost:8180/jenkins/` to return HTTP 200 and confirm **CloudAttack Security** is active under **Manage Jenkins > Plugins > Installed plugins**.
4. Open the existing failed build directly at `http://localhost:8180/jenkins/job/cloudattack-agent-01-%20test/16/cloudattack/`. The page must load in the normal Jenkins shell, show the complete persisted assessment, two critical findings and remediation, and provide filtering plus the redacted JSON and SARIF links. The Jenkins build must remain failed because its strict gate blocked it.
5. Open the job and select **CloudAttack Security** in its project sidebar. Confirm the severity totals render with a proper UTF-8 em dash and older builds without stored reports say **No CloudAttack report available**.

This retest uses build #16's already-persisted report and does not rerun the scanner or repeat the accepted CAJ3 runtime cases. The local CAJ4 qualification ran actual Jenkins pages through Test Harness rather than creating only Java action objects. The Harness is headless and produced HTML/HTTP assertions, not pixel screenshots. The completed local result is recorded in [`roadmap.md`](roadmap.md); hosted Linux and Windows CI must still run after a reviewed commit is pushed.
# CAJ5 cross-platform test requirements

The hosted matrix uses Java 21 and checks out CloudAttack Community at the exact source revision pinned in `.github/workflows/ci.yml`. It builds the test CLI outside Maven `target` and runs it through the Jenkins Test Harness remote agent. Run the same full qualification as CI:

```text
mvn -B clean verify "-Dcloudattack.test.engine=<absolute-path-to-cloudattack-v1.1.0>"
```

Do not build the engine into the plugin repository's Maven `target` directory. The engine is a test input only and is never bundled in the HPI. The fail-closed Surefire report guard requires the baseline executor cases, real-engine cases and CAJ5 remoting regressions to execute without skips; the single pre-existing Jenkins-generated properties skip is reported separately.

The CAJ5 remote-agent tests use file markers with bounded waits rather than fixed delay assumptions. A concurrent scan case holds multiple scanner processes until each build has reached the launch point, then releases them and checks build, policy and report isolation. Active disconnect tests model Jenkins Harness Remoting loss/reconnect, not an independently deployed agent service. For current results and remaining owner checks, see [`cross-platform-qualification.md`](cross-platform-qualification.md).

## CAJ6 security qualification

The earlier CAJ6 Harness run used BOM `7436.v02974117228b_`. Current qualification uses Jenkins 2.580.3 with BOM `7499.v83b_a_de8d2a_25`, selected in the CAJ8 POM. Run `mvn -B clean verify` with the pinned Community v1.1.0 test executable outside Maven `target`; hosted CI builds it from the pinned source revision in `.ci-engine` and stores the executable in runner temporary storage. Review [`security-hardening.md`](security-hardening.md) for dependency scope, advisories and residual risks. Do not run security tests against production infrastructure or real customer data.
