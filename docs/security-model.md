# Security model

## Trust boundaries and controls

| Boundary | Trust and controls |
| --- | --- |
| Jenkins administrator | Configures the approved installation name, agent executable path, expected 1.1.0 version, SHA-256 and timeout. Defines named policies, gate settings and optional SHA-256-pinned baseline/exception files. Protects engine/policy directories and agent assignments. Configuration requires `Jenkins.ADMINISTER`. |
| Job configurator | Selects a configured installation and administrator-defined policy by name, then provides a validated workspace-relative input path and one of two fixed input types. Cannot provide a binary path, URL, raw argument list, policy file path or credentials. |
| Build user | Can trigger jobs according to Jenkins authorization. The plugin requests no cloud credentials. Jenkins authorization remains authoritative. |
| Controller | Loads plugin code and coordinates the build. Controller and built-in node execution is rejected. Scanner process and filesystem checks are sent through the build's agent `Launcher` and `FilePath`. |
| Build agent | Runs the engine and inspects input/binary paths. Agent administrators, agent OS account, and workloads sharing that agent are trusted. A compromised agent can replace binaries, alter files, forge reports and observe scan data. |
| Workspace | Job-controlled and potentially hostile. Input is resolved on the assigned agent below the real workspace root, must be a regular file, and is rejected if traversal or symlink/junction resolution escapes the root. Input JSON is capped at 128 MiB. |
| Policy directory and files | Administrator-controlled on agents. Optional baseline and exception files must be simple filenames under the configured directory; the agent rejects symlinks and non-regular files, limits each file to 16 MiB and verifies its configured SHA-256 before use. Keep the directory writable only to trusted administrators. |
| Workspace engine configuration | Job-controlled. The plugin passes an explicit minimal config from agent system temporary storage and typed CLI policy flags, so a workspace `.cloudattack.yml` cannot silently replace the selected administrator policy. |
| Engine executable | Manually provisioned by an administrator. The agent computes SHA-256 and checks `cloudattack version` against the configured 1.1.0 identity before each scan. The checksum detects unexpected changes between provisioning and use; it does not protect against an actor who can replace both the executable and the configured checksum, or race a replacement after verification. Restrict write access to the executable directory and agent configuration. |
| Scan output | Scanner stdout is untrusted. The plugin captures at most 16 MiB, discards stderr, validates required JSON fields and records only sanitized status data. It does not render report HTML. |

## Current safeguards

- No engine binary is bundled or downloaded. There is no network call, telemetry, cloud credential request or scan HTTP endpoint.
- The controller is rejected before scanner execution. Structured arguments are passed through Jenkins `Launcher`; the plugin does not invoke `Runtime.exec`, `ProcessBuilder`, a shell, or a user-supplied command.
- Version output is bounded to 4 KiB; scan JSON is bounded to 16 MiB and input size to 128 MiB. A single administrator-configured timeout covers identity and scan operations. Jenkins interruption is propagated and `Proc` is killed on timeout/interruption.
- Scanner stdout and stderr are not written to the Jenkins console. Logs include only status, exit code, finding count and policy decision. Input contents, raw reports, scanner diagnostics, environment variables and credentials are not logged.
- JSON must match schema 1.2, the Community edition and configured version, the selected source type, compatibility metadata, redaction marker, analysis status, gate mode/decision and finding count. Missing or inconsistent output fails closed.
- Tool and policy descriptors expose no default installers or installer property descriptors. Runtime checks reject any persisted automatic installer before it can run. The plugin never installs a scanner or policy file.
- Policy input validation errors and engine exit code 2 fail the build. The engine validates baseline/exception schemas and exception reasons/expiry; expired or malformed exceptions therefore cannot silently suppress findings.
- Jelly uses `escape-by-default='true'`. Form validation is permission checked; tool configuration requires administrator permission. No state-changing HTTP endpoint is added.
- The plugin is MIT licensed. CloudAttack Community remains separately distributed under its own licence. Engine source and binary are absent from the plugin.

## Residual risks and deployment requirements

- **Agent trust and shared OS accounts:** Jenkins agent isolation is not a process sandbox. Avoid sharing agents with untrusted jobs. Use separate OS identities and dedicated, appropriately isolated agents for security-sensitive scans.
- **Executable integrity race:** hashing then executing a path has a time-of-check/time-of-use window. A checksum alone does not protect an executable directory writable by an attacker. Provision into administrator-owned, non-job-writable locations; agent administrators remain trusted.
- **Policy file integrity race:** baseline/exception hashing occurs before the engine opens the path. Keep the policy directory writable only to trusted administrators and isolate agents from jobs that can alter those files.
- **Workspace races:** input validation and scanner open are separate operations. A concurrent process on the same agent may replace the file after validation. Isolate builds and workspaces; treat all workspace data as attacker-controlled.
- **Links and filesystem semantics:** the plugin rejects symlinks and checks canonical paths to catch junction escapes, but filesystem races and platform-specific link behavior remain. Cross-platform qualification is pending.
- **Untrusted pull requests:** input plans and job definitions remain job-controlled. The selected administrator policy and its pinned sources are not read from the workspace, but users with job configuration permission may select any policy the administrator has exposed. Use Jenkins authorization and agent isolation to control who can configure jobs and which policies they can select. Do not expose credentials to untrusted jobs.
- **Resource exhaustion:** input, report, output and runtime are bounded. Agent CPU, disk use, process descendants, concurrent builds and scanner-specific memory use still require Jenkins/OS resource controls.
- **Output tampering:** JSON is captured from the scanner process channel and validated, but a compromised engine or build agent can fabricate output. A checksum is useful only under the trusted agent-directory assumptions above.

Any future state-changing endpoint must enforce Jenkins permissions, use POST and retain Jenkins CSRF protection. Add endpoints only when a concrete feature requires them.
