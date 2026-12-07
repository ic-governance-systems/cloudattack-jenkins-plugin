# Development

## Toolchain and compatibility

- Minimum Jenkins baseline: 2.568.3 LTS.
- Development and compilation Java: 21.
- Runtime Java: 21 or 25 for controller and agent on this Jenkins baseline.
- Maven: 3.9.6 or newer; the development environment has Maven 3.9.9.
- Jenkins plugin parent: `org.jenkins-ci.plugins:plugin:6.2250.va_d01d559a_209`.
- Jenkins dependency BOM: `io.jenkins.tools.bom:bom-2.568.x:7237.v5071b_f4589f1`.
- Initial engine integration: separately distributed CloudAttack Community v1.1.0.

The Jenkins LTS, parent and BOM are pinned together. The plugin artifact ID `cloudattack` was checked against the official Jenkins Update Center index on 2026-12-05; check again before hosting review. No engine dependencies or binaries are in the project.

## Build and qualification

Use Java 21 and run:

```text
mvn -B clean verify "-Dcloudattack.test.engine=<absolute-path-to-v1.1.0-cli>"
```

The engine path is required for the real v1.1.0 integration regression. The CI workflow checks out the read-only Community v1.1.0 source tag, builds a platform CLI into the runner's temporary directory, and supplies that path to Maven. For a local run, set the property to a separately verified v1.1.0 CLI. This must compile production and test code, execute unit and Jenkins Test Harness tests, run parent-managed static checks, and package `target/cloudattack.hpi`. Do not skip test, SpotBugs, or Spotless checks for qualification.

The Windows executor fixtures use a Java-only synthetic scanner packaged as a native app image by the JDK's `jpackage` on the Jenkins test agent; Linux retains its existing executable fixture. These cover adapter behavior without standing in for the real-engine regression, which invokes the pinned v1.1.0 CLI directly and through the Jenkins builder. The CI workflow runs the full command on `ubuntu-latest` and `windows-latest` and fails unless all 13 `LauncherEngineExecutorTest` cases execute without skips.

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

No real v1.1.0 scan was executed in this Codex environment. The real scanner outcomes recorded in `docs/roadmap.md` are owner-supplied Jenkins evidence and were not repeated during CAJ3 implementation. Hosted CI and all six runtime cases have been accepted for CAJ2; CAJ3's local Harness/CI qualification is tracked separately.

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

The verified HPI inspection found plugin ID `cloudattack`, version `0.1.0-SNAPSHOT`, minimum Jenkins `2.568.3`, MIT plugin metadata, and the declared Jenkins dependency `structs:362.va_b_695ef4fdf9`. The embedded plugin JAR contains its license/notice and Jelly resources. The HPI and embedded JAR contain no CloudAttack executable or engine source. CAJ2 owner runtime evidence and hosted CI acceptance are recorded in `roadmap.md`.

## Recorded development environment

Windows 11 x64; Java 21.0.13 at `C:\Program Files\Microsoft\jdk-21.0.13.103-hotspot` (PATH otherwise selects Zulu 17.0.13); Maven 3.9.9; Git 2.56.0.windows.4; Docker CLI 29.1.1 with no reachable daemon. No system-wide tools were installed. The local CAJ1 owner Jenkins demonstration was accepted from the owner's evidence.
