# CloudAttack Security for Jenkins

CloudAttack Security is a native Java Jenkins plugin for the separately distributed CloudAttack Community scanner. The plugin has a native Freestyle build step and uses Jenkins `SimpleBuildStep` APIs, with the proposed `cloudAttack` symbol annotated for future Pipeline use. Pipeline invocation has not been qualified. Its CAJ2 implementation supports administrator-managed v1.1.0 engine installations and agent-side scans of workspace-relative AWS IAM policy JSON or Terraform plan JSON.

CAJ2 implementation is present but not qualified as complete: a verified v1.1.0 executable was not supplied for real scans, and the current sandbox could not complete Maven test compilation. The fixture tests are not a substitute for the engine. See `docs/roadmap.md` and `docs/engine-integration.md` for evidence and remaining requirements.

## Compatibility

- Minimum Jenkins: 2.568.3 LTS.
- Plugin development and compilation: Java 21.
- Jenkins controller and agent runtime: Java 21 or 25, supported by the selected Jenkins baseline.
- Maven: 3.9.6 or newer; this project uses the pinned Jenkins plugin parent 6.2250.va_d01d559a_209 and dependency BOM 7237.v5071b_f4589f1.
- Initial engine target: CloudAttack Community v1.1.0, manually provisioned by a Jenkins administrator.

## Licence separation

This plugin is MIT licensed. CloudAttack Community is separately distributed under its own licence. Engine source and executables are not copied or bundled in the HPI. Formal Jenkins hosting and licensing approval remains pending.

## Build and verify

Use Java 21 and Maven 3.9.6 or newer:

```text
mvn -B clean verify
```

The installable HPI is written to `target/cloudattack.hpi`. CI runs verification and uploads test reports and the HPI; CI does not publish releases.

## Configure and run

1. A Jenkins administrator provisions and verifies the v1.1.0 executable on eligible agents.
2. Under **Manage Jenkins > Tools**, add a **CloudAttack Community CLI** installation with name, agent executable path, expected version `1.1.0`, verified SHA-256 and timeout.
3. A Freestyle job selects that installation, one supported input type and a workspace-relative input path.
4. The plugin rejects controller execution, checks the input and executable identity on the agent, then invokes the CLI through Jenkins `Launcher` with fixed structured arguments.
5. JSON output is captured and validated within a 16 MiB limit. Console output contains only sanitized status fields. Errors, gate blocks, timeouts and incomplete analysis fail the build.

The plugin does not download the scanner, accept job-supplied executable paths or arguments, request cloud credentials, transmit scan data or add telemetry. A successful Jenkins build requires a completed scan and a passed engine gate; a gate-blocked or incomplete scan fails closed.

See `docs/development.md` for isolated development and local agent instructions, `docs/security-model.md` for trust requirements, and `docs/engine-integration.md` for the exact supported CLI contract.
