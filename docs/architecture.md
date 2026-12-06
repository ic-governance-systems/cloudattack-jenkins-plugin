# Architecture

## CAJ1 foundation

The plugin is a Java Jenkins HPI. `CloudAttackBuilder` is registered through a Jenkins `@Extension` descriptor and implements `SimpleBuildStep`. Jenkins supplies the `Run`, workspace `FilePath`, assigned `Launcher`, environment and `TaskListener`. The descriptor is annotated with the proposed `cloudAttack` Pipeline symbol; Pipeline invocation remains unqualified.

CAJ1 accepted job configuration and deliberately failed closed because it did not execute a scan. That behavior was demonstrated by the owner on a local Jenkins controller. CAJ1 source and HPI contain no CloudAttack engine implementation or executable.

## CAJ2 execution path

1. An administrator manually provisions a CloudAttack Community 1.1.0 executable on approved agent machines and configures an installation name, agent path, expected version, SHA-256 and timeout. Jenkins Tool Locations can map paths per node. Jobs select only the installation name.
2. The build step rejects the built-in controller, resolves the selected tool for its assigned node, and uses `FilePath` agent callables to validate the workspace input and executable identity on that agent.
3. The agent-side input check resolves a regular file below the real workspace root, rejects traversal and symbolic-link escapes, and enforces the engine's 128 MiB JSON input limit.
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

## Interfaces and dependencies

`EngineCommand` describes fixed v1.1.0 arguments and typed policy settings, `EngineInstallation` carries administrator-selected engine identity, and `EngineExecutor` is the seam used by `LauncherEngineExecutor`. `CloudAttackToolInstallation` and `CloudAttackPolicyInstallation` are Jenkins `ToolInstallation` extensions with node-specific path translation. `AgentFiles` contains the `ControllerToAgentFileCallable` checks.

Production dependencies remain limited to Jenkins APIs and `structs` for the Pipeline symbol. Jenkins Test Harness and JUnit are test-scoped. No CloudAttack module, source, executable, network client, cloud SDK or telemetry dependency is present.

## Qualification boundary

The implementation has deterministic synthetic fixtures for its command/process/report contract. The owner supplied six real v1.1.0 Windows-agent acceptance cases for CAJ2, and hosted Linux/Windows CI passed on the accepted CAJ2 commit. CAJ2 is complete; CAJ3 implementation and qualification are in progress, and neither milestone qualifies other agent platforms. See `docs/roadmap.md` for status.
