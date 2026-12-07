# CloudAttack Jenkins plugin roadmap

This is an independent Jenkins plugin development track. It does not depend on CA16 container release engineering.

| Milestone | Scope | Status |
| --- | --- | --- |
| CAJ1 | Native Jenkins plugin foundation, fail-closed build step, configuration UI, engine contract, Test Harness, CI and security model | **Complete.** Owner supplied clean verification, HPI inspection and live Jenkins evidence. Initial commit `91a42e6`. |
| CAJ2 | Trusted Community v1.1.0 installation and real CLI execution on assigned agents | **Complete.** Owner runtime acceptance is recorded below. Signed commit `d32e62e8f670d8408a2dfa6fe7db59bdba7ddb70` is on `main`; hosted run `47663108794` passed on both Linux and Windows for that exact commit. |
| CAJ3 | Administrator-controlled security policy, explicit gate modes/severity, baseline and exception trust, incomplete-analysis UX | **Ready for signed commit and hosted Linux/Windows CI.** Owner runtime acceptance and local Windows qualification are complete. |
| CAJ4 | Native Jenkins findings UI and reports | Planned |
| CAJ5 | Cross-platform and remote-agent qualification | Planned; v1.1.0 release assets cover Linux amd64/arm64, Windows amd64 and macOS amd64/arm64, but plugin execution is not qualified on these platforms. |
| CAJ6 | Security hardening and regression testing | Planned |
| CAJ7 | HPI packaging and distribution qualification | Planned |
| CAJ8 | Official Jenkins hosting request, licensing review and release permissions | Pending formal approval; do not submit yet |
| CAJ9 | Official publication and adoption | Planned; requires prior hosting and release approval |

## Evidence and outstanding acceptance

CAJ1 owner evidence dated 2026-12-05: Java 21 `mvn -B clean verify` succeeded; 13 reported tests (12 passed, 1 skipped, zero failures/errors); owner-reported HPI was 16,312 bytes with SHA-256 `FA6A06B147E11F43E977FFEFC5984A749EBBC5150D4139346D63BEAD295A4236`; live Jenkins confirmed plugin load, native step/UI, validation, configuration persistence, and fail-closed execution. `InjectedTest.testProperties(URL)[1]` was skipped because `No properties file found - skipping test`. See `docs/development.md` for exact evidence.

CAJ2 implementation uses Jenkins Launcher and FilePath, rejects the built-in controller, selects an administrator-managed engine, checks v1.1.0 version/checksum, validates agent workspace inputs, bounds timeout and stdout capture, propagates cancellation, parses JSON schema 1.2, and fails closed on invalid output, incomplete analysis or blocked gate. The Windows Jenkins test agent runs a JDK-packaged Java fixture; Linux retains its executable fixture. Both are synthetic adapter fixtures, not CloudAttack scans. Local Windows `mvn -B clean verify` passed with 24 tests reported: 23 passed, 0 failures, 0 errors, and 1 Jenkins-generated properties test skipped. All 8 executor tests ran. SpotBugs reported zero findings and Spotless passed.

The owner supplied actual runtime evidence recorded below. The verified Community v1.1.0 executable is separately provisioned on Windows agent `cloudattack-agent-01`; it is not bundled in this plugin. The accepted commit is `d32e62e8f670d8408a2dfa6fe7db59bdba7ddb70`. Hosted CI run [`47663108794`](https://github.com/ic-governance-systems/cloudattack-jenkins-plugin/actions/runs/47663108794) completed successfully for that exact SHA: `verify (ubuntu-latest)` and `verify (windows-latest)` both passed. The owner reports a 2m 36s run with two artifacts. No hosting request, release tag or publication occurred.

The existing CAJ1 live Jenkins demonstration is accepted and is not repeated here. CAJ2 is complete after owner runtime acceptance and hosted Linux/Windows CI passed on the signed `main` commit. No engine source or executable is bundled. No hosting request, Update Center publication, release tag or plugin release publication is part of these milestones.

CAJ2-UI-FIX1 and final acceptance: the global engine installation form uses Jenkins' standard `ToolInstallation.global.jelly` repeatable installation row and renders all five fields directly. Agent-specific Tool Locations, executable identity verification and server-side automatic-installer rejection remain in place. The actual-page Test Harness verifies `/configureTools` add/save/reload, job selection, invalid SHA-256 rejection and blocked automatic provisioning. Full offline `clean verify` passed locally: 26 tests, 25 passed, zero failures/errors, one pre-existing Jenkins properties test skipped; all eight executor tests and both actual-UI tests ran; SpotBugs reported zero findings and Spotless passed. The 43,011-byte HPI SHA-256 is `AC0E997A3A7E423EE26815458F94D6CE3C5D3F210D1AFEF7C05EAE0196BBB218`. Owner signed commit `d32e62e8f670d8408a2dfa6fe7db59bdba7ddb70` (GPG valid) was pushed to `main`; hosted run `47663108794` passed both matrix jobs for that SHA.

### CAJ2 owner runtime evidence (owner supplied, recorded 2026-12-06)

The owner reports CloudAttack Community v1.1.0 provenance verified, confirms the global Tools configuration now works, and identifies `cloudattack-agent-01` as the Windows agent used for real scanner execution. These are owner-reported results; no executable or Jenkins instance was accessed during this closeout.

| Case | Runtime evidence supplied by owner | Acceptance interpretation |
| --- | --- | --- |
| Restricted IAM role inventory | `execution=completed`; `engineVersion=1.1.0`; `analysis=complete`; `findings=0`; `policyMode=report-only`; `gateDecision=passed`; `exitCode=0`; Jenkins **SUCCESS** | Passed |
| Insecure IAM role inventory | `execution=completed`; `engineVersion=1.1.0`; `analysis=complete`; `findings=2`; `policyMode=report-only`; `gateDecision=passed`; `exitCode=0`; Jenkins **SUCCESS** | Passed; report-only permits findings without blocking |
| Controller execution | `execution=controller-rejected`; Jenkins **FAILURE** | Passed expected controller rejection |
| Standalone IAM policy input | `execution=error`; `exitCode=2`; Jenkins **FAILURE**; CLI message: `unsupported IAM input: expected RoleDetailList or Roles` | Passed expected input rejection; confirms IAM input must be role inventory JSON |
| Safe Terraform plan | `execution=completed`; `engineVersion=1.1.0`; `analysis=complete`; `findings=0`; `policyMode=report-only`; `gateDecision=passed`; `exitCode=0`; Jenkins **SUCCESS** | Passed in recorded owner Jenkins build 10 |
| Incomplete Terraform plan | `execution=incomplete`; `analysis=incomplete`; `findings=1`; `policyMode=report-only`; `gateDecision=blocked`; `exitCode=1`; Jenkins **FAILURE** | Passed expected fail-closed rejection in recorded owner Jenkins build 11 |

The standalone-policy result was produced by the engine CLI itself, not by a Jenkins form validator. The safe Terraform plan and `unknown-critical` incomplete-analysis fixture match the v1.1.0 engine tag; the actual Jenkins records for the two cases are builds 10 and 11 in the retained owner Jenkins home. The engine repository was read only. These acceptance checks are complete; do not repeat them.

### CAJ3 implementation scope

CAJ3 adds typed, validated administrator-controlled policy selection; explicit `report-only`, `new-or-changed`, and `all` gate modes and severity thresholds; centrally trusted baseline/exception sources with validation and expiry; explicit incomplete-analysis behavior that defaults to fail-closed; and clear Jenkins build status plus sanitized report status. Explicit policy settings must override any workspace-discovered `.cloudattack.yml`. Preserve saved-job compatibility with the built-in report-only/high/block policy. Include Jenkins Test Harness coverage for permissions, saved configuration, gate mapping, exception expiry, incomplete analysis and report redaction.

### CAJ3 implementation and local qualification update (2026-12-06)

The plugin now provides a native Jenkins `CloudAttackPolicyInstallation` under **Manage Jenkins > Tools**. Administrators define named gate policies, severity thresholds, incomplete-analysis handling, and optional baseline/exception filenames pinned by SHA-256. Jobs choose a named policy; older saved jobs with no policy retain report-only/high/block defaults. The agent checks configured policy files as regular files under the selected agent-specific directory, rejects symbolic links and oversized files, and verifies their configured digest before CLI use. The adapter supplies a plugin-owned minimal config from agent temporary storage with explicit typed CLI flags, preventing workspace `.cloudattack.yml` discovery from changing policy. The engine remains read-only and remains responsible for schema, exception reason and expiry validation. Full finding rendering remains CAJ4 scope.

On Windows 11 AMD64 with Java 21 and Maven 3.9.9, `mvn -B clean verify` completed successfully. Surefire reported 36 tests: 35 passed, zero failures/errors and one pre-existing Jenkins properties test skipped (`No properties file found - skipping test`). All 11 `LauncherEngineExecutorTest` cases ran without skips. The actual-page Jenkins Harness covers policy Tools add/save/reload, all policy fields and select values, job selection, invalid path rejection and automatic-installer blocking; an authorization test verifies anonymous users cannot fill or validate administrator policy fields. Executor fixtures cover policy argument mapping, workspace config isolation, incomplete-analysis report mode, pinned file checks, fail-closed engine policy errors, and sanitized output. The expiry-error case uses a synthetic CLI to exercise the exit-2 fail-closed contract; it does not claim an actual v1.1.0 engine run. SpotBugs reported zero findings, Spotless passed, and the Surefire CI guard passed with 11 executor tests and zero skips.

The generated `target/cloudattack.hpi` is 63,284 bytes with SHA-256 `26E28D1DAA78E26040284201D100D2EB15ACD566767F2F536F7967FA1055EE55`; the embedded plugin JAR contains the policy class and Jelly/help resources and no engine binary. CAJ3 remains **in progress** pending hosted Linux/Windows CI and owner acceptance of the new policy behavior. This source has not been committed or pushed; no CAJ3 owner runtime scan, release or publication was performed.

### CAJ3-FIX1 — live configuration persistence regression (2026-12-06)

The retained `work-caj2/` job configuration was inspected read-only and only field-presence metadata was extracted. It contained a saved policy selection and input fields but no `installationName`, matching the builder's pre-execution incomplete-configuration rejection. The actual Tools page then reproduced the reported upgrade symptom in Jenkins Test Harness: an engine installation created and visible through the page disappeared after controller restart. The custom CLI and policy `ToolDescriptor` implementations delegated form binding but neither loaded descriptor XML during construction nor saved it after configuration. The CLI could therefore be missing from the restarted instance and unavailable to job configuration; saving the job without a CLI selection left `installationName` absent.

Both descriptors now follow Jenkins' tool persistence pattern by loading their descriptor state at startup and saving after configuration submission. Runtime validation remains fail-closed and emits sanitized field-specific statuses for an unavailable workspace, missing CLI, missing input type, missing workspace-relative path, invalid type, and unavailable installation.

The integrated Jenkins Test Harness regression creates the CLI and policy together using the actual global Tools page, verifies their fields and dropdowns, saves and reloads a new job, exercises a legacy CAJ2-style job with no policy setter, restarts Jenkins, reopens both configuration pages, and executes the UI-saved CAJ3 builder on its agent. The focused regression passed. Full `mvn -B clean verify` passed on Java 21: Surefire reported 37 tests, 36 passed, zero failures/errors and one pre-existing injected-properties test skipped; all 12 executor tests ran without skips. SpotBugs reported zero findings, Spotless passed, and the Surefire CI guard passed with 12 executor tests and zero skips. The corrected HPI is 63,571 bytes with SHA-256 `19C8AB7C6AA93C41AE16B199474460D32D5971C11AD9611E228D271D5E4CCD13`; its embedded plugin JAR contains both ToolInstallation classes and configuration resources, with no engine executable bundled. CAJ3-FIX1 local qualification is complete. CAJ3 remains **in progress** pending hosted CI and owner acceptance; this fix is uncommitted and unpushed, and no owner runtime scan, release or publication was performed.

### CAJ3-FIX1 exception-policy diagnosis (2026-12-06)

The owner-retained Test5 policy configuration places `caj3-valid-exceptions.json` and its digest in the Baseline JSON fields, leaving the Exception JSON fields unset. Direct execution with the plugin-equivalent strict `all` policy confirmed the distinction: no exceptions returned exit 1 with a blocked gate; the same valid document passed through `--exceptions` returned exit 0 with both findings excepted; an expired document through `--exceptions` returned exit 2 with `Failed to evaluate security gate: exception for finding ... is expired at the evaluation time`; the valid exception document passed through `--baseline` returned exit 2 with `Invalid gate configuration: baseline is malformed or contains unsupported fields`. This confirms Test5's exit 2 is caused by the saved policy field assignment. The executable identity, input and exception file digests matched the persisted administrator configuration; the plugin command construction and policy staging do not need changing for this case.

The plugin now captures at most 8 KiB of scanner stderr in memory for an exit-2 result and emits only fixed safe diagnostic codes, including `invalid-baseline-file`, `invalid-exception-file`, and `expired-exception`. Adapter I/O failures receive fixed phase codes; raw engine text, paths, exception identities, reasons, and input values are not written to build logs. Tool help and the integration guide explicitly distinguish baseline documents from exception documents. A real v1.1.0 Jenkins Harness regression covers direct and plugin execution for strict mode with no exceptions, valid exceptions, expired exceptions, and the Test5-style misbound baseline.

The initial in-place Harness attempt was blocked by sandbox access to Jenkins' temporary controller/agent home, and Maven could not clean the locked pre-existing root `target`. These were worked around by running in an isolated source copy with the required temporary filesystem access; the focused real-engine Harness passed. Final full qualification and HPI inspection remain the closeout gates.

### CAJ3 final owner acceptance (2026-12-07)

The owner reports these completed live Jenkins cases; the demonstrations were not repeated during closeout:

| Case | Owner result |
| --- | --- |
| Monitor, two findings | Exit 0; Jenkins SUCCESS |
| Strict, two findings | Exit 1; Jenkins FAILURE |
| Safe Terraform, zero findings | Exit 0; Jenkins SUCCESS |
| Incomplete Terraform under Strict and Monitor | Exit 1; Jenkins FAILURE |
| Workspace report-only override under Strict | Exit 1; Jenkins FAILURE |
| Existing baselined risks, two findings | Exit 0; Jenkins SUCCESS |
| Newly introduced risks, four findings | Exit 1; Jenkins FAILURE |
| Missing baseline / restored baseline | Exit -1 and FAILURE / exit 0 and SUCCESS |
| Valid Strict exceptions, two findings | Exit 0; Jenkins SUCCESS, demonstrated twice |
| Expired exceptions | Exit 2; Jenkins FAILURE; selected policy was confirmed from saved configuration |

The direct engine expiry rejection was independently verified in the CAJ3-FIX1 strict-mode investigation. The real-engine Harness case executes the pinned Community v1.1.0 CLI for strict no-exception, valid exception, expired exception, and exception-as-baseline cases. The focused Harness test passed on Windows. Integrity regressions now cover baseline content and digest tampering, exception content tampering, and missing exception files. A separate Jenkins Harness test covers Tools configuration, CLI and policy persistence through controller restart, job persistence, and execution after reload.

### CAJ3 enforcement boundaries and deployment limits

Enforced by the plugin: global tool and policy validation endpoints require Jenkins `ADMINISTER`; the build step rejects controller execution; jobs cannot supply executable paths or arbitrary scanner arguments; workspace inputs are workspace-relative; baseline and exception files are constrained to the administrator-configured agent directory and checked for regular-file status, symbolic-link traversal, size, and configured SHA-256; scanner output and policy errors are fail-closed and sanitized. Explicit plugin config and typed CLI arguments prevent workspace `.cloudattack.yml` from weakening the selected policy.

Jenkins job authorization remains the enforcement boundary for whether a job may be reconfigured. A user with job Configure permission may select any configured policy, including a weaker one, clear the optional policy selection (which preserves the compatible report-only/high/incomplete-block defaults), or remove the scanner step. The plugin does not make scanner presence or a minimum policy mandatory across all jobs. Enforce those requirements with Jenkins authorization, protected job definitions, and organization-level build governance.

Filesystem trust is an administrator deployment responsibility. The executable and policy directory must be protected from build identities that can write to them; grant the agent read access and restrict writes to administrators. SHA-256 is checked before launch, but verification and later file opening are separate operations, so a writer with agent filesystem access can race or replace a file after the check. The plugin cannot protect a trusted path from a malicious job running as the same operating-system identity.

Final Windows local qualification completed in an isolated source copy using `mvn -B clean verify` with the pinned Community v1.1.0 CLI test binary, followed by the Surefire guard. Surefire reported 38 tests: 37 passed, zero failures/errors and one pre-existing injected-properties skip; all 13 executor tests ran without skips. The real-engine Jenkins Harness covered Strict without exceptions, valid exceptions, expired exceptions, and an exception document misbound as a baseline. Baseline content and digest tampering, exception content/digest tampering, and a missing exception file were rejected. CLI and policy Tools configuration, job configuration, and persistence across controller restart passed. SpotBugs reported zero findings and Spotless passed. The HPI is 65,882 bytes with SHA-256 `A53178DA3C03ADC6B742EAD03709B6CD6BD571E05E7EF2E393AB0DF869090358`; it contains the plugin classes and policy help resources but no engine binary. The isolated source copy matched every intended tracked/untracked project source file at qualification time.

The plugin roadmap and `ic-cyber/CloudAttack_Master_Roadmap.md` now contain the owner evidence and local qualification. The Community engine repository was not modified. Hosted Linux and Windows CI remain the next qualification step; no commit, push, release, or publication was made. CAJ3 is ready for signed commit and hosted CI, but hosted qualification must pass before calling the milestone fully closed.
