# CloudAttack Community engine integration contract

## Evidence and version boundary

The initial integration target is the separately distributed CloudAttack Community v1.1.0 release. This contract was checked against the v1.1.0 tag's CLI implementation, documentation, schemas, tests and integration examples in the read-only engine repository. The engine repository was not modified.

The relevant scanner and report implementation is unchanged between v1.1.0 and the inspected origin/main. The differences found in current main concern release workflows, container publication/recovery, and supporting release documentation and scripts. The plugin pins its integration contract to v1.1.0 and verifies the configured binary version and SHA-256 at run time.

CloudAttack Community has its own licence. This plugin is MIT licensed. No engine implementation source or executable belongs in this repository or HPI.

## CLI contract available in v1.1.0

Commands:

- scan
- baseline create --from-report <report> --output <file>
- version

A scan accepts exactly one input:

- --input <file>: AWS IAM role inventory JSON. The top-level JSON object must contain a `RoleDetailList` or `Roles` array. This is the role-inventory shape returned by AWS IAM account-authorization-details output. A standalone IAM policy document is unsupported and produces `unsupported IAM input: expected RoleDetailList or Roles`.
- --terraform-plan <file>: Terraform plan JSON produced by terraform show -json.

See [`../examples/README.md`](../examples/README.md) for working input examples. The `IAM_JSON` choice in Jenkins is labelled **AWS IAM role inventory JSON** to make this input contract clear.

Terraform plan analysis covers the documented IAM roles, inline role policies, managed IAM policies, role-policy attachments and policy attachments subset. The engine does not parse HCL, execute Terraform, query a live cloud, calculate effective permissions, or prove exploitability.

The engine integration examples document producing a compatible plan JSON using either Terraform or OpenTofu commands. That is plan-generation guidance, not a separate OpenTofu parser/API or a tested compatibility guarantee. The engine accepts the Terraform plan JSON format; the v1.1.0 documentation does not qualify OpenTofu versions. Jenkins must not claim OpenTofu support until separately qualified.

Supported output format values are text, json and sarif. The CLI supports --output, --format, --mode, --minimum-severity, --fail-on, --incomplete-analysis, --config, --baseline, --exceptions, --redact-sensitive/--no-redact-sensitive, --evaluation-time and explicit provenance fields --scan-id, --repository, --commit-sha, --git-ref and --pull-request. Modes are report-only, new-or-changed and all; severity values are low, medium, high and critical; incomplete-analysis accepts block or report. The legacy --fail-on selects all mode unless an explicit --mode is provided. Config precedence is built-in defaults, then the selected or discovered .cloudattack.yml, then explicit CLI flags. If both severity flags are supplied, --minimum-severity wins. The Jenkins plugin exposes typed administrator-managed policy settings and passes the policy as explicit CLI flags.

## Results and reports

- Exit 0: scan completed without a blocking gate decision.
- Exit 1: selected security gate blocked the result. Incomplete analysis blocks by default.
- Exit 2: invalid arguments, input, configuration, engine execution, or report failure.

The default policy is report-only, HIGH minimum severity, incomplete analysis block. Modes are report-only, new-or-changed and all. A finding threshold and gate result have mode-specific semantics; report-only does not convert malformed input or execution errors into a pass. Explicit incomplete-analysis report removes only the incompleteness-based block. The plugin accepts an incomplete report only when its selected policy explicitly says `report` and the engine returns exit 0 with a passed gate.

JSON report schema is 1.2. SARIF output is SARIF 2.1.0 with CloudAttack properties. Reports include provenance and scan/gate/completeness details. JSON schema 1.2 contains additive fields; consumers that reject unknown fields need explicit compatibility handling. Baseline creation requires a complete, unredacted JSON report compatible with the engine's schema.

The CLI default discovers .cloudattack.yml; policy can also be selected with --config. Baseline and exceptions can be specified explicitly. Exception entries require an exact finding ID, a non-empty reason and a future RFC3339 expiry. Malformed or expired entries are errors; exceptions cannot change incomplete-analysis status or suppress unrelated findings. The plugin creates an explicit minimal config outside the workspace, sends it via `--config`, passes the selected typed policy as explicit CLI flags and only accepts administrator-pinned baseline/exception files after agent-side SHA-256 verification. Workspace policy discovery therefore cannot weaken this integration. Keep the administrator policy directory and its files under trusted control.

## Failure and incomplete-analysis handling

Exit 0 is only an engine-completed result; exit 1 is a gate block; exit 2 is an execution/input/configuration error. The Jenkins adapter must preserve all three states and any timeout/cancellation. It must never map “engine unavailable,” a missing report, malformed output, or an incomplete invocation to a passing scan. For an engine exit 2, the console may show a fixed `engineDiagnostic` code such as `invalid-baseline-file`, `invalid-exception-file`, or `expired-exception`. Agent-side validation and launch failures also use fixed codes such as `agent-input-validation-failed` or `trusted-exception-validation-failed`. These codes classify the engine's stderr or identify the failing adapter phase without exposing raw paths, exception IDs, reasons, or input values. Configure exception documents and their digest in the Exception fields; putting one in the Baseline fields causes the engine to reject the baseline document.

The default incomplete-analysis behavior blocks. An explicit report policy can pass incompleteness only as configured by trusted policy. It does not make invalid input or scanner failures successful. Unknown or malformed security-critical Terraform facts can lead to explicit analysis errors or incomplete findings; do not silently reinterpret them as safe.

## Identity, privacy, platforms and metadata

Version output includes scanner version, revision and build date metadata. JSON provenance contains scanner name, edition, version, revision, build date, input type and digest, coverage scope, limitations and optional caller-supplied repository/commit/ref/PR values. Caller-provided provenance is not cryptographically verified.

The CLI's static file analysis does not require AWS credentials, a CloudAttack account or a service call. The engine documentation says scan data is not sent to an IC Governance Systems service and telemetry is not required. Reports can expose infrastructure metadata; raw plans and unredacted reports need protected storage. Redaction reduces report detail but retains hashes and selected metadata.

The v1.1.0 release supports Linux amd64/arm64, Windows amd64, and macOS amd64/arm64. This describes published native release support, not Jenkins qualification. CAJ2 must independently qualify process execution, file handling, cancellation and packaging on every advertised agent OS.

## Jenkins adapter boundary

The implementation selects only an administrator-managed engine installation. The supported installation identity is fixed to Community v1.1.0 and includes an agent path, expected SHA-256 and a 1–600 second timeout. Node Tool Locations may translate the administrator path for a node. Jobs can select the installation name, one supported input type, and a workspace-relative path; they cannot supply an executable, URL, arbitrary argument or credential.

The build step sends fixed structured arguments through Jenkins `Launcher` on the assigned non-controller agent. For either input type, the suffix is the same; baseline and exception flags are present only when configured:

```text
cloudattack scan --input <workspace-relative-file> --format json --config <agent-temp-config> --mode <typed-policy-mode> --minimum-severity <typed-threshold> --incomplete-analysis <block-or-report> --redact-sensitive=true [--baseline <pinned-agent-file>] [--exceptions <pinned-agent-file>]
cloudattack scan --terraform-plan <workspace-relative-file> --format json --config <agent-temp-config> --mode <typed-policy-mode> --minimum-severity <typed-threshold> --incomplete-analysis <block-or-report> --redact-sensitive=true [--baseline <pinned-agent-file>] [--exceptions <pinned-agent-file>]
```

Before scanning, the adapter validates the input on the agent, checks the executable is an executable regular file within the configured size limit, calculates its SHA-256, and runs `cloudattack version`. The version output must match the configured 1.1.0 identity and include revision/build metadata. The scan report is captured from stdout into a bounded buffer (16 MiB); stderr is drained and discarded. No report file is created in the workspace and scanner output is never copied into the console.

The adapter validates JSON schema `1.2`, tool name `cloudattack`, edition `community`, expected tool version, expected source type, `compatibility.engine_version`, `compatibility.report_schema`, a true sensitive-redaction marker, supported analysis and gate values, selected policy values and finding-count consistency. Exit 0 with a passed gate is accepted; incomplete analysis is accepted only under explicit `report` policy. Exit 1 is accepted only as a reported gate block and fails the Jenkins build. Exit 2, unexpected exit codes, timeout, missing/oversized/malformed/inconsistent JSON, wrong version, wrong checksum or invalid pinned policy files fail the build. Console status remains sanitized.

Jenkins Test Harness fixtures exercise adapter edge cases but are not CloudAttack Community. Linux tests retain an agent-side executable fixture. Windows tests package the Java-only synthetic fixture into a native app image with the agent JDK's `jpackage`; production execution still goes directly through Jenkins `Launcher` and does not invoke a shell. The Surefire guard requires all 19 `LauncherEngineExecutorTest` cases, including the original 14-case baseline, to run with zero skips on both operating systems. The additional real-engine Terraform cases are separate engine evidence; synthetic fixtures prove the adapter contract only.

The owner reports that CloudAttack Community v1.1.0 provenance was verified and supplied actual Windows-agent results for restricted and insecure IAM inventories, controller rejection, unsupported standalone policy input, a safe Terraform plan, and incomplete-analysis rejection. The recorded evidence and hosted CI confirmation are in [`roadmap.md`](roadmap.md). The Terraform fixtures remain in [`../examples/README.md`](../examples/README.md). The engine repository remains read-only and is not included in this plugin.

The CLI can automatically discover `.cloudattack.yml`, but the plugin disables workspace discovery by supplying a minimal agent-temp config and typed explicit policy flags. Global Jenkins Tool configuration owns policy settings; Jenkins job configuration selects an administrator-defined policy by name. Existing jobs that have no selected policy continue with report-only/high/block defaults.

The plugin rejects invalid UTF-8 and reports with JSON nesting deeper than 64 before parsing. It still caps report output at 16 MiB and validates schema, required metadata, typed findings, severity/gate totals and selected policy. The agent process inherits the Jenkins build/agent environment; keep credentials out of scan jobs unless the scanner requires them, and use a dedicated agent with a minimal service environment. See [`security-hardening.md`](security-hardening.md).

CAJ4 report parsing stores only a bounded allowlist from schema 1.2. The engine supplies tool version, completeness, gate decision, severity totals and finding identity/title/severity/rule/remediation/classification/risk/gate fields. Jenkins supplies build linkage, timestamps, selected named policy, plugin execution status and fixed diagnostic codes. The plugin does not retain engine provenance, content digest, input path, resource address, finding evidence, raw JSON or stderr. Engine exception expiry is not a finding-report field; an expiry rejection is represented as an error, while valid excepted results display the engine's `excepted` gate outcome without claiming an expiry date. See [`report-schema.md`](report-schema.md) for the exact plugin JSON and SARIF mapping.

The hash/version check and process launch are separate operations. Agent administrators must protect the executable directory from job users; the checksum does not stop an actor with write access from replacing the approved binary between verification and execution. Workspace validation also has a residual check/open race. Restrict these builds to appropriately isolated agents.
# Cross-platform real-engine qualification

The hosted workflow checks out CloudAttack Community at pinned revision `5862f5a61ca865170a2fca8566a32d114ba90e97`, builds v1.1.0 with a revision-bearing build identity outside Maven `target`, and supplies that executable to Jenkins Test Harness tests through `cloudattack.test.engine`. The Harness launches it through Jenkins `Launcher` on a remote test agent. Tests include the engine's role inventory input and Terraform plan examples/test fixtures for safe, blocking, incomplete and malformed cases.

The Terraform test copies under `src/test/resources/io/jenkins/plugins/cloudattack/real-engine-terraform-*.json` are test-only copies of examples or test data from the pinned Community revision. The Community checkout remains read-only; the plugin does not ship the engine or these test fixtures in the HPI. A Harness agent is a Remoting endpoint running on the same hosted OS machine as the test controller, so this evidence is separate from a live independently deployed Linux agent.

For the complete Linux/Windows evidence and owner retest steps, see [`cross-platform-qualification.md`](cross-platform-qualification.md).
