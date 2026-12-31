# Architecture

## CAJ1 foundation

The plugin is a Java Jenkins HPI. `CloudAttackBuilder` is registered through a Jenkins `@Extension` descriptor and implements `SimpleBuildStep`. Jenkins supplies the `Run`, workspace `FilePath`, assigned `Launcher`, environment and `TaskListener`. The descriptor is annotated with the proposed `cloudAttack` Pipeline symbol; Pipeline invocation remains unqualified.

CAJ1 accepted job configuration and deliberately failed closed because it did not execute a scan. That behavior was demonstrated by the owner on a local Jenkins controller. CAJ1 source and HPI contain no CloudAttack engine implementation or executable.

## CAJ2 execution path

1. An administrator manually provisions a CloudAttack Community 1.1.0 executable on approved agent machines and configures an installation name, agent path, expected version, SHA-256 and timeout. Jenkins Tool Locations can map paths per node. Jobs select only the installation name.
2. The build step rejects the built-in controller, resolves the selected tool for its assigned node, and uses `FilePath` agent callables to validate the workspace input and executable identity on that agent.
3. The agent-side input check resolves each path component and permits links that resolve below the real workspace root. Jenkins `FilePath.isDescendant` performs the agent-side containment check on the resolved path; traversal and links resolving outside are rejected. The final path must be a regular file and is capped at the engine's 128 MiB JSON input limit.
4. The plugin constructs a fixed list of CLI arguments from the supported input type and validated relative path. It checks `cloudattack version` output, expected version and executable SHA-256 before scanning.
5. Jenkins `Launcher` starts the scanner in the assigned workspace with a single deadline. The build step captures at most 16 MiB of JSON stdout, discards stderr without logging it, and preserves interruption/cancellation.
6. The plugin parses and validates report schema, tool edition/version, input source type, analysis completeness, gate mode/decision, compatibility metadata, redaction marker and finding count. It treats exit 0, gate-block exit 1, and execution-error exit 2 as distinct states. Missing, oversized, malformed, incomplete, inconsistent or unexpected output fails closed.
7. Jenkins logs only bounded status fields; it never prints the input, command line, report body or scanner diagnostics.

## CAJ3 policy path

1. An administrator creates named **CloudAttack Security Policy** tool installations. Each stores a typed gate mode, severity threshold, incomplete-analysis behavior, and optional baseline/exception filenames with expected SHA-256 values. Jenkins Tool Locations can provide a per-agent policy directory.
2. Job configuration selects only an administrator-defined policy name. Existing saved jobs with no policy selection keep the built-in `report-only`/`high`/`block` defaults.
3. Before execution, the plugin validates configured policy files on the assigned agent as regular files under the trusted directory, rejects symbolic links, enforces a 16 MiB size limit and checks each configured digest.
4. The plugin writes a minimal `version: 1` configuration to the agent system temporary directory and supplies it with `--config` plus explicit mode, severity and incomplete-analysis flags. This prevents job-controlled workspace `.cloudattack.yml` discovery from changing the selected policy. Pinned baseline and exception paths are passed as explicit CLI flags.
5. The engine validates baseline/exception contents, including exception reasons and future expiry. The plugin maps blocked gates and policy errors to failed Jenkins builds; incomplete analysis succeeds only when the selected administrator policy uses `report` and the engine returns a passed result. Console status remains sanitized.

No scanner process is launched on the controller. The executable and report are not copied into the HPI. Scan JSON is read from bounded stdout, avoiding a plugin-created report file in the untrusted workspace.

## CAJ4 report and dashboard path

The v1.1.0 JSON schema 1.2 report is first validated by `LauncherEngineExecutor`. Only a plugin-owned allowlist is copied into `EngineScanReport`: engine version, analysis status, gate mode/threshold/decision, finding counts, and bounded finding title, severity, rule ID, stable identity, remediation, change classification, risk impact and gate outcome. Scanner provenance, content hashes, paths, resource addresses, evidence, raw output, stderr, secrets and unrecognized fields are not retained. A second plugin-side check rejects inconsistent counts, unknown enum values, excessive finding counts and malformed lengths; display strings receive bounded secret/identifier redaction.

`CloudAttackBuilder` attaches a `CloudAttackRunAction` to the matching Jenkins `Run` before validation or launch. It saves bounded per-step records through Jenkins' build storage lifecycle (`Run.save()`/build XML); the action is serialized with the build, reloads through `RunAction2`, and is naturally removed with that build by deletion and retention. It stores at most 20 scans per build and up to 100 findings per scan; parser validation is bounded at 5,000 findings and report stdout at 16 MiB. Failed validation, missing configuration, incomplete analysis, timeout, scanner errors and blocked gates remain distinguishable and are never presented as a passed assessment. Multiple build steps append distinct records.

The build action supplies a Jenkins-native build report rendered through the standard Jenkins layout, and redacted JSON and SARIF 2.1.0 attachment endpoints. Jelly uses escape-by-default and displays only allowlisted strings. It exposes no arbitrary engine HTML. Endpoint access and the action target enforce `Item.READ` for the build. A transient project action computes a request-time summary from at most 30 retained recent runs, performs no indexing or background work, and enforces project `Item.READ`. It separates latest build, latest scan and latest complete assessment; comparisons are limited to matching input type, policy, gate settings and engine version, while explicitly warning that content scope may still differ. Missing reports are labelled as unavailable without inferring that no scan was performed.

The plugin-generated JSON is `cloudattack-jenkins-report/v1`. SARIF maps safe finding fields to SARIF 2.1.0 results and omits locations/artifacts because the plugin does not retain validated location data. Exception expiry is not present in the engine report contract and is not fabricated; an engine error such as expiry rejection appears as a sanitized failed scan. See [`report-schema.md`](report-schema.md).

## Interfaces and dependencies

`EngineCommand` describes fixed v1.1.0 arguments and typed policy settings, `EngineInstallation` carries administrator-selected engine identity, and `EngineExecutor` is the seam used by `LauncherEngineExecutor`. `CloudAttackToolInstallation` and `CloudAttackPolicyInstallation` are Jenkins `ToolInstallation` extensions with node-specific path translation. `AgentFiles` contains the `ControllerToAgentFileCallable` checks.

The build-step input type and policy form fields remain `f:select` controls backed by persisted string values. `CloudAttackBuilder` stores `IAM_JSON` or `TERRAFORM_PLAN_JSON`; the policy stores CLI values such as `report-only`, `new-or-changed`, `all`, `block`, and `report`. Converting these fields to `f:enum` would change data binding from the existing string contract to enum binding and risks changing how existing job and tool XML is loaded or saved. The current selectors validate against the same typed engine enums while preserving their saved values and CLI spellings, so no migration is introduced.

Production code uses Jenkins core APIs, including Jenkins core's `@Symbol` annotation; it has no separately declared Jenkins plugin runtime dependency. Jenkins Test Harness and JUnit are supplied through the Jenkins plugin parent for tests. No CloudAttack module, source, executable, network client, cloud SDK or telemetry dependency is present.

## CAJ6 security boundaries

The scanner output parser rejects malformed UTF-8 and JSON nesting deeper than 64 before constructing JSON objects. It retains the 16 MiB output bound and validates schema, counts, enums, field lengths and cross-field consistency. Report display redaction includes common GitHub, GitLab and Slack token forms in addition to existing secret assignments, AWS identifiers, access-key patterns and URL credentials. These are heuristic safeguards; they do not replace the engine redaction contract or OS trust.

The build step's `Launcher` inherits its agent/build environment. The plugin neither logs values nor requests credentials, but a process can read variables explicitly bound to its Jenkins job. Jenkins process-launch APIs add overrides to inherited agent environment rather than providing a portable way to erase all inherited values. Use a dedicated agent and do not bind credentials to scan jobs unless necessary.

Policy file and executable SHA-256 checks precede their later use by the CLI. A writer with access to those locations can race replacement. Plugin policy enforcement also remains optional at job level: Jenkins `Configure` permission can change policy selection or remove the scanner step. See [`threat-model.md`](threat-model.md), [`security-hardening.md`](security-hardening.md), and [`secure-deployment.md`](secure-deployment.md).

At the earlier CAJ6 review, the Harness used BOM `7436.v02974117228b_`. CAJ8 updates the current qualification BOM to `7499.v83b_a_de8d2a_25` with Jenkins 2.580.3; current builds should use that POM-managed version. Deployments must still install current Jenkins security updates.

## Qualification boundary

The implementation has deterministic synthetic fixtures for its command/process/report contract and a real v1.1.0 integration regression. CAJ3 owner acceptance and hosted Linux/Windows CI are complete on signed commit `90a644973593df33b64c0bfbd7f97f219585c9a7`, run `47798961658`. Neither milestone qualifies platforms outside the tested Linux and Windows CI matrix or the owner's Windows agent. CAJ4 reporting extends those boundaries; see `docs/roadmap.md` for current qualification status.

## CAJ5 cross-platform execution boundary

Scanner input validation, executable identity checks, policy-file verification, temporary policy configuration and process launch happen on the assigned Jenkins agent through `FilePath` and `Launcher`. Controller execution is rejected. The scanner executable is provisioned separately and is never copied into the HPI.

The hosted workflow is configured to build the pinned CloudAttack Community v1.1.0 source on Linux and Windows and run it through Jenkins Test Harness remote `DumbSlave` agents. The latest hosted success predates CAJ5 and is recorded against the accepted CAJ4 commit; the CAJ5 regression suite still needs its Linux/Windows hosted rerun. The local CAJ5 Windows run confirms the Remoting/Launcher path on Windows. Harness agents are co-located with their controllers on the CI host. The owner has supplied live Windows-agent execution evidence; a separately deployed Linux agent and agent-service restart remain open. See [`cross-platform-qualification.md`](cross-platform-qualification.md) for the evidence matrix and support boundary.

Each builder invocation stages its own policy configuration and report record. A build action retains up to 20 validated scan records. Concurrent build reports stay associated with their own Jenkins `Run`; multiple steps in one build append records instead of replacing earlier reports. Jenkins build deletion and retention remove the associated action with the build.
