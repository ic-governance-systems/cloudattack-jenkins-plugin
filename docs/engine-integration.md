# CloudAttack Community engine integration contract

## Evidence and version boundary

The initial integration target is the separately distributed CloudAttack Community v1.1.0 release. This contract was checked against the v1.1.0 tag's CLI implementation, documentation, schemas, tests and integration examples in the read-only engine repository. The engine repository was not modified.

The relevant scanner and report implementation is unchanged between v1.1.0 and the inspected origin/main. The differences found in current main concern release workflows, container publication/recovery, and supporting release documentation and scripts. CAJ2 must recheck the precise qualified binary and its version metadata before integration.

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

Supported output format values are text, json and sarif. The CLI supports --output, --format, --mode, --minimum-severity, --fail-on, --incomplete-analysis, --config, --baseline, --exceptions, --redact-sensitive/--no-redact-sensitive, --evaluation-time and explicit provenance fields --scan-id, --repository, --commit-sha, --git-ref and --pull-request. Modes are report-only, new-or-changed and all; severity values are low, medium, high and critical; incomplete-analysis accepts block or report. The legacy --fail-on selects all mode unless an explicit --mode is provided. Config precedence is built-in defaults, then the selected or discovered .cloudattack.yml, then explicit CLI flags. If both severity flags are supplied, --minimum-severity wins. CAJ2 should pass only options represented by validated typed configuration; CAJ1 exposes none of these as operational settings.

## Results and reports

- Exit 0: scan completed without a blocking gate decision.
- Exit 1: selected security gate blocked the result. Incomplete analysis blocks by default.
- Exit 2: invalid arguments, input, configuration, engine execution, or report failure.

The default policy is report-only, HIGH minimum severity, incomplete analysis block. Modes are report-only, new-or-changed and all. A finding threshold and gate result have mode-specific semantics; report-only does not convert malformed input or execution errors into a pass. Explicit incomplete-analysis report removes only the incompleteness-based block.

JSON report schema is 1.2. SARIF output is SARIF 2.1.0 with CloudAttack properties. Reports include provenance and scan/gate/completeness details. JSON schema 1.2 contains additive fields; consumers that reject unknown fields need explicit compatibility handling. Baseline creation requires a complete, unredacted JSON report compatible with the engine's schema.

The CLI default discovers .cloudattack.yml; policy can also be selected with --config. Baseline and exceptions can be specified explicitly. Exception entries require an exact finding ID, a non-empty reason and a future RFC3339 expiry. Malformed or expired entries are errors; exceptions cannot change incomplete-analysis status or suppress unrelated findings. Repository policy, baseline, exceptions, and plan input are untrusted when contributed through a pull request; a centrally controlled workflow is needed when policy must not be weakened.

## Failure and incomplete-analysis handling

Exit 0 is only an engine-completed result; exit 1 is a gate block; exit 2 is an execution/input/configuration error. The Jenkins adapter must preserve all three states and any timeout/cancellation. It must never map “engine unavailable,” a missing report, malformed output, or an incomplete invocation to a passing scan.

The default incomplete-analysis behavior blocks. An explicit report policy can pass incompleteness only as configured by trusted policy. It does not make invalid input or scanner failures successful. Unknown or malformed security-critical Terraform facts can lead to explicit analysis errors or incomplete findings; do not silently reinterpret them as safe.

## Identity, privacy, platforms and metadata

Version output includes scanner version, revision and build date metadata. JSON provenance contains scanner name, edition, version, revision, build date, input type and digest, coverage scope, limitations and optional caller-supplied repository/commit/ref/PR values. Caller-provided provenance is not cryptographically verified.

The CLI's static file analysis does not require AWS credentials, a CloudAttack account or a service call. The engine documentation says scan data is not sent to an IC Governance Systems service and telemetry is not required. Reports can expose infrastructure metadata; raw plans and unredacted reports need protected storage. Redaction reduces report detail but retains hashes and selected metadata.

The v1.1.0 release supports Linux amd64/arm64, Windows amd64, and macOS amd64/arm64. This describes published native release support, not Jenkins qualification. CAJ2 must independently qualify process execution, file handling, cancellation and packaging on every advertised agent OS.

## CAJ2 adapter boundary

The implementation selects only an administrator-managed engine installation. The supported installation identity is fixed to Community v1.1.0 and includes an agent path, expected SHA-256 and a 1–600 second timeout. Node Tool Locations may translate the administrator path for a node. Jobs can select the installation name, one supported input type, and a workspace-relative path; they cannot supply an executable, URL, arbitrary argument or credential.

The build step sends the fixed structured arguments through Jenkins `Launcher` on the assigned non-controller agent:

```text
cloudattack scan --input <workspace-relative-file> --format json --incomplete-analysis block --redact-sensitive=true
cloudattack scan --terraform-plan <workspace-relative-file> --format json --incomplete-analysis block --redact-sensitive=true
```

Before scanning, the adapter validates the input on the agent, checks the executable is an executable regular file within the configured size limit, calculates its SHA-256, and runs `cloudattack version`. The version output must match the configured 1.1.0 identity and include revision/build metadata. The scan report is captured from stdout into a bounded buffer (16 MiB); stderr is drained and discarded. No report file is created in the workspace and scanner output is never copied into the console.

The adapter validates JSON schema `1.2`, tool name `cloudattack`, edition `community`, expected tool version, expected source type, `compatibility.engine_version`, `compatibility.report_schema`, a true sensitive-redaction marker, supported analysis and gate values, and finding-count consistency. Exit 0 is accepted only for complete analysis and a `passed` gate decision. Exit 1 is accepted only as a reported gate block. Incomplete analysis, exit 2, unexpected exit codes, timeout, missing/oversized/malformed/inconsistent JSON, wrong version, or wrong checksum fail the build. A gate-blocked result is a successful scanner execution but a failing Jenkins build; the console uses separate status fields.

CAJ2 fixtures exercise these semantics but are not CloudAttack Community. Linux tests retain the existing agent-side executable fixture. Windows tests package the same Java-only synthetic fixture into a native app image with the agent JDK's `jpackage`; production execution still goes directly through Jenkins `Launcher` and does not invoke a shell. CI requires all eight executor tests to run with zero skips on both operating systems. These fixtures prove the adapter contract only; they are not engine validation.

The owner reports that CloudAttack Community v1.1.0 provenance was verified and supplied actual Windows-agent results for restricted and insecure IAM inventories, controller rejection, and unsupported standalone policy input. The recorded evidence and its source are in [`roadmap.md`](roadmap.md). The Terraform-plan and incomplete-analysis Jenkins acceptance cases remain to be run against the same owner-verified v1.1.0 installation; exact job configuration and fixture provenance are in [`../examples/README.md`](../examples/README.md). The engine repository remains read-only and is not included in this plugin.

The engine automatically discovers `.cloudattack.yml` and supports explicit `--config`. This initial plugin does not surface trusted policy selection; jobs may therefore be influenced by discovered workspace policy. CAJ3 must define administrator-controlled policy, baseline/exception trust, gate mode, severity and incomplete-analysis settings. The plugin currently always requests JSON, redaction and `--incomplete-analysis block`; it does not claim zero findings or a passed gate without a validated report.

The hash/version check and process launch are separate operations. Agent administrators must protect the executable directory from job users; the checksum does not stop an actor with write access from replacing the approved binary between verification and execution. Workspace validation also has a residual check/open race. Restrict these builds to appropriately isolated agents.
