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

No scanner process is launched on the controller. The executable and report are not copied into the HPI. Scan JSON is read from bounded stdout, avoiding a plugin-created report file in the untrusted workspace.

## Interfaces and dependencies

`EngineCommand` describes the fixed v1.1.0 arguments, `EngineInstallation` carries administrator-selected identity, and `EngineExecutor` is the seam used by `LauncherEngineExecutor`. `CloudAttackToolInstallation` is a Jenkins `ToolInstallation` with node-specific path translation. `AgentFiles` contains the `ControllerToAgentFileCallable` checks.

Production dependencies remain limited to Jenkins APIs and `structs` for the Pipeline symbol. Jenkins Test Harness and JUnit are test-scoped. No CloudAttack module, source, executable, network client, cloud SDK or telemetry dependency is present.

## Qualification boundary

The implementation has deterministic synthetic fixtures for its command/process/report contract. The owner has supplied real v1.1.0 Windows-agent evidence for four cases. CAJ2 remains incomplete pending the two remaining real-engine Jenkins checks and hosted Linux/Windows CI on the corrected commit; this does not qualify other agent platforms. See `docs/roadmap.md` for status.
