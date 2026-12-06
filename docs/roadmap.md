# CloudAttack Jenkins plugin roadmap

This is an independent Jenkins plugin development track. It does not depend on CA16 container release engineering.

| Milestone | Scope | Status |
| --- | --- | --- |
| CAJ1 | Native Jenkins plugin foundation, fail-closed build step, configuration UI, engine contract, Test Harness, CI and security model | **Complete.** Owner supplied clean verification, HPI inspection and live Jenkins evidence. Initial commit `91a42e6`. |
| CAJ2 | Trusted Community v1.1.0 installation and real CLI execution on assigned agents | **Incomplete.** Owner supplied actual Windows agent evidence for provenance, the corrected Tools UI, and four runtime cases. Terraform-plan and incomplete-analysis Jenkins checks remain outstanding. The signed local commit timed out in configured GPG pinentry, and hosted Linux/Windows CI has not run for this correction. |
| CAJ3 | Administrator-controlled security policy, explicit gate modes/severity, baseline and exception trust, incomplete-analysis UX | Recommended scope is recorded below; do not implement until CAJ2 is accepted. |
| CAJ4 | Native Jenkins findings UI and reports | Planned |
| CAJ5 | Cross-platform and remote-agent qualification | Planned; v1.1.0 release assets cover Linux amd64/arm64, Windows amd64 and macOS amd64/arm64, but plugin execution is not qualified on these platforms. |
| CAJ6 | Security hardening and regression testing | Planned |
| CAJ7 | HPI packaging and distribution qualification | Planned |
| CAJ8 | Official Jenkins hosting request, licensing review and release permissions | Pending formal approval; do not submit yet |
| CAJ9 | Official publication and adoption | Planned; requires prior hosting and release approval |

## Evidence and outstanding acceptance

CAJ1 owner evidence dated 2026-12-05: Java 21 `mvn -B clean verify` succeeded; 13 reported tests (12 passed, 1 skipped, zero failures/errors); owner-reported HPI was 16,312 bytes with SHA-256 `FA6A06B147E11F43E977FFEFC5984A749EBBC5150D4139346D63BEAD295A4236`; live Jenkins confirmed plugin load, native step/UI, validation, configuration persistence, and fail-closed execution. `InjectedTest.testProperties(URL)[1]` was skipped because `No properties file found - skipping test`. See `docs/development.md` for exact evidence.

CAJ2 implementation uses Jenkins Launcher and FilePath, rejects the built-in controller, selects an administrator-managed engine, checks v1.1.0 version/checksum, validates agent workspace inputs, bounds timeout and stdout capture, propagates cancellation, parses JSON schema 1.2, and fails closed on invalid output, incomplete analysis or blocked gate. The Windows Jenkins test agent runs a JDK-packaged Java fixture; Linux retains its executable fixture. Both are synthetic adapter fixtures, not CloudAttack scans. Local Windows `mvn -B clean verify` passed with 24 tests reported: 23 passed, 0 failures, 0 errors, and 1 Jenkins-generated properties test skipped. All 8 executor tests ran. SpotBugs reported zero findings and Spotless passed.

The owner supplied actual runtime evidence recorded below. The verified Community v1.1.0 executable is separately provisioned on Windows agent `cloudattack-agent-01`; it is not bundled in this plugin. The Windows local HPI was inspected: ID `cloudattack`, version `0.1.0-SNAPSHOT`, minimum Jenkins `2.568.3`, MIT plugin metadata, dependency `structs:362.va_b_695ef4fdf9`, plugin JAR and Jelly/license resources present, and no CloudAttack engine source or binary. Hosted Linux/Windows CI for the corrected UI change is not confirmed. See `examples/README.md` for the exact remaining Jenkins checks.

The existing CAJ1 live Jenkins demonstration is accepted and is not repeated here. No engine source or executable is bundled. CAJ2 is not complete until the remaining Terraform-plan and incomplete-analysis Jenkins checks pass and hosted Linux and Windows CI pass for the corrected commit. No hosting request, Update Center publication, release tag or plugin release publication is part of these milestones.

CAJ2-UI-FIX1 (2026-12-06): corrected the global engine installation form to use Jenkins' standard `ToolInstallation.global.jelly` repeatable installation row; the plugin `config.jelly` renders the five installation fields directly. Agent-specific Tool Locations and runtime executable identity verification remain in place. The CloudAttack descriptor exposes no installer properties or default installers, and builds fail closed if an installation contains an `InstallSourceProperty`. Actual-page Jenkins Test Harness coverage adds and saves an installation on `/configureTools`, verifies all fields and values after reload, selects and saves it in job configuration, rejects an invalid SHA-256 submission, and verifies automatic provisioning is blocked. The full offline `clean verify` passed on 2026-12-06 using the cached Jenkins Maven repository: 26 tests, 25 passed, zero failures/errors, one pre-existing Jenkins properties test skipped; all eight executor tests and both actual-UI tests ran; SpotBugs reported zero findings and Spotless passed. `target/cloudattack.hpi` is 43,011 bytes with SHA-256 `AC0E997A3A7E423EE26815458F94D6CE3C5D3F210D1AFEF7C05EAE0196BBB218`. UI source and tests are staged locally, but no commit was created because configured GPG pinentry timed out; nothing was pushed. Hosted Linux/Windows CI has not run for this corrected source.

### CAJ2 owner runtime evidence (owner supplied, recorded 2026-12-06)

The owner reports CloudAttack Community v1.1.0 provenance verified, confirms the global Tools configuration now works, and identifies `cloudattack-agent-01` as the Windows agent used for real scanner execution. These are owner-reported results; no executable or Jenkins instance was accessed during this closeout.

| Case | Runtime evidence supplied by owner | Acceptance interpretation |
| --- | --- | --- |
| Restricted IAM role inventory | `execution=completed`; `engineVersion=1.1.0`; `analysis=complete`; `findings=0`; `policyMode=report-only`; `gateDecision=passed`; `exitCode=0`; Jenkins **SUCCESS** | Passed |
| Insecure IAM role inventory | `execution=completed`; `engineVersion=1.1.0`; `analysis=complete`; `findings=2`; `policyMode=report-only`; `gateDecision=passed`; `exitCode=0`; Jenkins **SUCCESS** | Passed; report-only permits findings without blocking |
| Controller execution | `execution=controller-rejected`; Jenkins **FAILURE** | Passed expected controller rejection |
| Standalone IAM policy input | `execution=error`; `exitCode=2`; Jenkins **FAILURE**; CLI message: `unsupported IAM input: expected RoleDetailList or Roles` | Passed expected input rejection; confirms IAM input must be role inventory JSON |

The standalone-policy result was produced by the engine CLI itself, not by a Jenkins form validator. Ready-to-use examples and exact setup for the two remaining cases are in `examples/README.md`: the verified v1.1.0 safe Terraform plan and `unknown-critical` incomplete-analysis fixture. The engine repository was read only; the copied fixtures match the `v1.1.0` tag. Do not repeat the two successful IAM demonstrations.

### CAJ3 recommended implementation scope (not started)

After CAJ2 acceptance, add typed, validated administrator-controlled policy selection; explicit `report-only`, `new-or-changed`, and `all` gate modes and severity thresholds; centrally trusted baseline/exception sources with validation and expiry; explicit incomplete-analysis behavior that defaults to fail-closed; and clear Jenkins build status plus sanitized findings/report presentation. Define workspace policy precedence and prevent untrusted job content from silently weakening controller policy. Include migration/default behavior and Jenkins Test Harness coverage for permissions, saved configuration, gate mapping, exception expiry, incomplete analysis and report redaction. This is a proposal only; CAJ3 implementation has not begun.
