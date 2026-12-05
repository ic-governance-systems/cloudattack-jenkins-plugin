# Security model

## Trust boundaries

| Boundary | Trust and controls |
| --- | --- |
| Jenkins administrator | Selects the engine installation and global policy in CAJ2. Must protect executable integrity and agent assignments. CAJ1 has no engine installation setting. |
| Job configurator | Controls the workspace-relative input path. Path validation rejects absolute paths, parent traversal, current-directory segments, and control characters. The configured value is untrusted. |
| Build user | May trigger jobs according to Jenkins authorization. Credentials are not requested by this plugin. |
| Controller | Loads plugin code and coordinates builds. CAJ1 performs no scan process launch, network call, or input read on the controller. |
| Build agent | Future scanner execution must use Jenkins Launcher on the assigned agent and FilePath for its workspace. The adapter must reject the controller or built-in node. Agent administrators and workloads remain trusted according to Jenkins' agent security model. |
| Workspace | Build-controlled and potentially hostile, especially for pull requests. CAJ2 must constrain reads to the workspace, account for symlinks and races, and avoid trusting workspace-provided executables. |
| Engine executable | In CAJ2, must be provisioned and integrity-checked by an administrator. Jobs cannot select arbitrary executable paths or URLs. CAJ1 bundles and downloads no engine. |
| Scan output | In CAJ2, is untrusted data. Bound it, avoid logging raw input or secrets, escape rendered text, and never render report-supplied HTML. CAJ1 emits only fixed text. |

## Current safeguards

- No scanner or arbitrary command is executed.
- No cloud credentials, external transmission, telemetry, scan endpoint, or binary download is introduced.
- Workspace input paths are validated in the data-bound constructor and at form validation.
- The configuration help is static and HTML-escaped by Jenkins Jelly; user input is not included in HTML.
- The descriptor's read-only form validation checks Jenkins READ permission. No state-changing web endpoint exists.
- Jenkins core handles job configuration submissions, authentication, authorization and CSRF protection.
- A build invocation logs that the scan is unavailable and throws AbortException. It cannot report a successful scan.
- Plugin source and engine licensing are kept separate. The engine source and executable are not included.

## CAJ2 and later risks to address

- **Command injection:** pass typed arguments through Launcher; never assemble shell commands or interpolate untrusted values.
- **Workspace traversal:** normalize paths beneath FilePath, reject traversal and absolute paths, and resolve on the agent.
- **Symbolic links and races:** reject symlink escapes and use agent-side safe file operations; recheck at open time to reduce time-of-check/time-of-use races.
- **Agent trust:** run only on an assigned non-controller agent with the administrator-selected engine; document that a compromised agent can alter binaries, inputs and reports.
- **Executable integrity:** verify administrator-provisioned version and digest; do not auto-download arbitrary binaries.
- **Untrusted pull requests:** treat plans, policy files, baselines, exceptions and workspace executables as attacker-controlled; do not expose secrets to untrusted jobs.
- **Report injection:** bound output, sanitize diagnostics, escape Jelly/rendered report content, and never trust embedded HTML.
- **Resource exhaustion:** impose bounded runtime, output size, input size and cancellation; terminate the agent process on timeout or interruption.
- **Credential exposure:** do not print command lines, environment contents, raw plans, secrets or unredacted reports.

Any future endpoint that changes configuration must require appropriate Jenkins permissions and use POST with Jenkins CSRF protection. Avoid adding endpoints without a concrete need.
