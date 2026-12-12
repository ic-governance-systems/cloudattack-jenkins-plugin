# CloudAttack Security for Jenkins

CloudAttack Security is a Jenkins Freestyle build-step plugin for the separately installed CloudAttack Community scanner. It analyzes AWS IAM role inventory JSON (`RoleDetailList` or `Roles`) and Terraform plan JSON on trusted build agents. Standalone IAM policy JSON is unsupported; Pipeline invocation is not qualified.

## Supported environment

- Jenkins 2.580.3 or newer, with Java supported by that Jenkins release; plugin qualification uses Java 21.
- CloudAttack Community v1.1.0 installed and verified separately by an administrator.
- Linux and Windows x86-64 are covered by hosted Test Harness qualification. An independent Linux agent remains an owner acceptance gate; other platforms are not claimed.

## Install and run

Jenkins hosting approval and Update Center availability are pending. For the current approved distribution route, manual HPI installation, dependencies, checksum verification and engine provisioning are described in [Installation](docs/installation.md). Start with the [Quickstart](docs/quickstart.md) and synthetic [examples](examples/README.md).

The plugin runs the scanner through Jenkins `Launcher` on a trusted agent. It verifies the configured executable and administrator-managed policy files, rejects controller execution, validates bounded JSON reports, and provides build and project security dashboards with redacted JSON/SARIF exports. All existing Community integration functionality remains free.

## Security and project status

The Jenkins wrapper is MIT licensed. The Community engine has its own license and is not bundled in the HPI; Jenkins hosting must review this separate distribution arrangement. Jenkins users with job Configure permission can change optional policy selection or remove the scanner step; use protected job governance where that matters. See the [security model](docs/security-model.md), [secure deployment](docs/secure-deployment.md), and [threat model](docs/threat-model.md).

CAJ8 hosting corrections are prepared locally; the official Jenkins checker must be rerun on the pushed source before compliance is confirmed. Read [hosting compliance status](docs/hosting-compliance.md), [the roadmap](docs/roadmap.md), and [the release process](docs/release-process.md). Jenkins CD is manual-only and defaults to validation-only. No official Update Center listing is claimed.

## Development

Use Java 21 and Maven 3.9.6 or newer. Run `mvn -B clean verify` with the pinned Community test engine configured as described in [Development](docs/development.md). The pinned engine is a test input; its source and binary are not included in the plugin.
