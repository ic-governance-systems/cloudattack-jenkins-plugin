# Installation

## Support boundary

The plugin's declared minimum is Jenkins 2.580.3 and Java 21. The CAJ5/CAJ6 automated qualification used Linux and Windows x86-64 runners; an independently installed Ubuntu agent remains an owner acceptance gate. Do not infer support for macOS, ARM, other Java baselines, or all later Jenkins versions from that matrix.

The plugin is MIT licensed. It does not bundle or install the CloudAttack Community executable. The supported engine integration is Community v1.1.0, installed separately by the Jenkins administrator. The engine uses its own license and distribution terms; review those before provision or redistribution.

Official Jenkins Update Center availability and Jenkins hosting approval are pending. Install only an approved candidate HPI from the repository's reviewed release-candidate evidence. A CI development HPI is not a public release.

## Prerequisites

- Jenkins 2.580.3 or newer, running on a Java version supported by that Jenkins installation; this plugin was qualified with Java 21.
- The Jenkins `structs` plugin at the version required by the HPI manifest (`362.va_b_695ef4fdf9` for the qualified build). In an online Jenkins, install the dependency from the configured trusted Update Center first. For offline installations, transfer and verify the dependency HPI separately.
- A dedicated trusted build agent and a compatible CloudAttack Community v1.1.0 executable. The plugin's test engine source revision is `5862f5a61ca865170a2fca8566a32d114ba90e97`; this is an integration qualification pin, not a fabricated engine download URL.
- Synthetic or authorized IAM role inventory JSON or Terraform plan JSON. The engine does not apply Terraform or call AWS during these scans.

## Verify and install the plugin

1. Obtain `cloudattack.hpi`, `SHA256SUMS`, `cloudattack-sbom.json`, `build-provenance.json`, and release notes from one approved candidate artifact.
2. Verify the HPI digest using [artifact verification](artifact-verification.md). Verify the GitHub artifact attestation when present; a SHA-256 checksum on its own is not a publisher signature.
3. In Jenkins, open **Manage Jenkins > Plugins > Advanced settings**, upload `cloudattack.hpi`, and install/restart as directed. For a filesystem installation, place the HPI under `JENKINS_HOME/plugins` using the normal Jenkins plugin installation convention and restart Jenkins. Install the declared `structs` dependency first if it is not available from the configured Update Center.
4. After restart, check **Manage Jenkins > Plugins > Installed** for **CloudAttack Security** and confirm the version. Review controller logs for plugin load or dependency errors.

Never overwrite or reuse a published version. The release workflow rejects an existing GitHub release. Before publication, an owner must enable GitHub release immutability and verify it in repository settings; this was not configured by the CAJ7 work. A future Jenkins-hosted release must also use a new version.

## Provision the scanner and trusted policy files

1. Obtain the Community executable through its authorized distribution channel and follow the engine's own license. No download URL or checksum is supplied here because those must be copied from the actual approved engine release.
2. On each eligible agent, put the executable in a protected administrator-managed directory. Verify `cloudattack version` reports v1.1.0 and calculate SHA-256 locally (`Get-FileHash -Algorithm SHA256` on PowerShell or `sha256sum` on Linux).
3. Protect the executable and policy directories so administrators can write and the agent service can read/execute; ordinary build identities must not replace them. Do not share these agents with untrusted jobs.
4. In **Manage Jenkins > Tools**, add **CloudAttack Community CLI** with a unique name, agent executable path, expected version, verified SHA-256 and timeout. Use node-specific Tool Locations when paths differ.
5. Optionally add a **CloudAttack Security Policy** installation. Set gate mode (`report-only`, `new-or-changed`, or `all`), minimum severity, incomplete-analysis behavior and any trusted baseline or exception file names/digests. Keep policy files outside workspaces in the administrator-controlled policy directory.

## Configure a Freestyle job

Add **Build Steps > CloudAttack Security**. Select the trusted CLI, policy, supported input type, and workspace-relative input file. Do not bind credentials unless the scanner needs them; scanner processes inherit the Jenkins agent/build environment.

For a first run, use the [quickstart](quickstart.md) with synthetic files. Open **CloudAttack Security** in the build sidebar and project sidebar. Reports and exports require `Item.READ`. Jenkins users with job `Configure` permission can change optional policy selection or remove the build step; use protected job governance for security enforcement.

See [examples](../examples/README.md), [security deployment](secure-deployment.md), and the [combined acceptance procedure](cross-platform-qualification.md) for details and known limits.
