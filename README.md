# CloudAttack Security for Jenkins

CloudAttack Security is a native Java Jenkins plugin for the separately distributed CloudAttack Community scanner. The plugin has a native Freestyle build step and uses Jenkins `SimpleBuildStep` APIs, with the proposed `cloudAttack` symbol annotated for future Pipeline use. Pipeline invocation has not been qualified. It supports administrator-managed v1.1.0 engine installations and agent-side scans of workspace-relative AWS IAM role inventory JSON or Terraform plan JSON.

The IAM input is a role inventory object containing a top-level `RoleDetailList` or `Roles` array, such as AWS IAM `get-account-authorization-details` output. A standalone IAM policy document is unsupported and returns an input error. See [`examples/README.md`](examples/README.md) for ready-to-use IAM, Terraform, and incomplete-analysis examples, plus the current qualification status.

## Compatibility

- Minimum Jenkins: 2.580.3 LTS (patched after the October 2026 Jenkins core advisory).
- Plugin development and compilation: Java 21.
- Jenkins controller and agent runtime: Java 21 or 25, supported by the selected Jenkins baseline.
- Maven: 3.9.6 or newer; this project uses the pinned Jenkins plugin parent 6.2250.va_d01d559a_209 and dependency BOM 7436.v02974117228b_.
- Initial engine target: CloudAttack Community v1.1.0, manually provisioned by a Jenkins administrator.
- Hosted CAJ5 and CAJ6 CI passed on Ubuntu and Windows Jenkins Test Harness agents. The signed CAJ6 commit and run `48269886697` passed Maven verify, the Surefire report guard, and artifact upload on both OS jobs. Artifact metadata is available, but payload downloads were denied to the current workspace identity; see [`docs/roadmap.md`](docs/roadmap.md). Hosted Harness agents exercise Remoting but run on the controller's CI host. An independently deployed Linux agent and its service restart remain owner acceptance gates. macOS, ARM, and other platform combinations are not claimed as Jenkins-qualified.

## Licence separation

This plugin is MIT licensed and existing Community plugin functionality remains free. CloudAttack Community is separately distributed under its own licence. Engine source and executables are not copied or bundled in the HPI. Formal Jenkins hosting and licensing approval remains pending; official Update Center availability is not claimed. See the [dependency inventory and advisory assessment](docs/dependency-inventory.md).

## Build and verify

Use Java 21 and Maven 3.9.6 or newer:

```text
mvn -B clean verify
```

Development builds use `0.1.0-SNAPSHOT` and write `target/cloudattack.hpi`. The manual candidate workflow accepts `0.1.0-rc.N` or `0.1.0`, qualifies both OSes, and creates a checksum/SBOM/provenance bundle. It neither creates release tags nor publishes. Release publication requires a separately approved, owner-signed annotated tag and a protected GitHub environment. See the [release process](docs/release-process.md), [release qualification](docs/release-qualification.md), [artifact verification](docs/artifact-verification.md), [dependency inventory](docs/dependency-inventory.md), [installation](docs/installation.md), and [quickstart](docs/quickstart.md).

## Configure and run

1. A Jenkins administrator provisions and verifies the v1.1.0 executable on eligible agents.
2. Under **Manage Jenkins > Tools**, add a **CloudAttack Community CLI** installation with name, agent executable path, expected version `1.1.0`, verified SHA-256 and timeout.
3. Optionally add a **CloudAttack Security Policy** installation. Choose `report-only`, `new-or-changed` or `all`, set a minimum severity and retain the default fail-closed incomplete-analysis behavior unless reporting incomplete results is an approved choice. Baseline and exception files must live in an administrator-managed agent directory and be pinned by SHA-256.
4. A Freestyle job selects the CLI installation, a policy (or the backward-compatible built-in `report-only`/`high`/`block` default), **AWS IAM role inventory JSON** or **Terraform plan JSON**, and a workspace-relative input path. IAM input must contain `RoleDetailList` or `Roles`; a standalone IAM policy JSON document is rejected.
5. The plugin rejects controller execution, checks the input, executable identity and any pinned policy sources on the agent, then invokes the CLI through Jenkins `Launcher` with fixed structured arguments. It supplies an explicit plugin-owned config and policy flags so workspace `.cloudattack.yml` files cannot override the selected policy.
6. JSON output is captured and validated within a 16 MiB limit. Console output contains only sanitized status fields. Errors, gate blocks, timeouts and incomplete analysis fail the build unless the selected administrator policy explicitly allows reporting incomplete analysis.

The plugin does not download the scanner, accept job-supplied executable or policy paths or arguments, request cloud credentials, transmit scan data or add telemetry. A successful Jenkins build requires a valid report and a passed engine gate; policy input errors always fail closed.

## Native security reports

Each CloudAttack build step adds a **CloudAttack Security** report to its Jenkins build page, including when configuration, the scanner, analysis completeness, or a gate fails. The report distinguishes a complete scan with zero findings from findings, an incomplete scan and an execution error. A build without a stored report is labelled **No CloudAttack report available**; absence of a report alone does not prove that no scan was attempted. Multiple steps are stored as separate scans. Finding titles, remediation, rule and stable finding identifiers, severity, and engine-supplied change/risk/gate classifications are retained only after schema validation and plugin redaction. Each build stores at most 20 scans and 100 displayed findings per scan; larger accepted results show the retained total and omitted count.

An authorized build reader can download a redacted plugin JSON report or SARIF 2.1.0 from the build report. These exports deliberately omit infrastructure locations, input evidence, source locations and artifacts. A **CloudAttack Security** project page summarizes at most 30 recent builds and links to build reports. Trend comparisons require matching input type, policy, gate mode, minimum severity and engine version; matching those settings does not prove that input contents or scope match. Build actions live with Jenkins build storage and are removed when Jenkins deletes the build or applies retention. The JSON and SARIF fields are documented in [`docs/report-schema.md`](docs/report-schema.md).

All report pages and downloads require Jenkins `Item.READ` for the build or project. Storage remains inside Jenkins build records; the plugin adds no external database, service, telemetry, registration or internet requirement. See [`docs/security-model.md`](docs/security-model.md) for the allowlist, retention and deployment limitations.

See `docs/development.md` for isolated development and local agent instructions, `docs/security-model.md` for trust requirements, and `docs/engine-integration.md` for the exact supported CLI contract.

See [`docs/cross-platform-qualification.md`](docs/cross-platform-qualification.md) for the CAJ5 evidence matrix, known remote-process limits, Linux agent setup and the consolidated owner acceptance procedure.

For the security boundary and current hardening review, see [`docs/threat-model.md`](docs/threat-model.md), [`docs/security-hardening.md`](docs/security-hardening.md), [`docs/secure-deployment.md`](docs/secure-deployment.md), and [`SECURITY.md`](SECURITY.md). The scanner process inherits the agent/build environment; do not bind credentials to scan jobs unless required. Jenkins job Configure permission can change the selected policy or remove the scanner step.
