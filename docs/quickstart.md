# Quickstart: first CloudAttack Jenkins scan

This runbook uses a disposable Jenkins controller, a trusted agent, and synthetic example files. It does not require AWS credentials or Terraform to run.

## 1. Install and provision

Follow [installation](installation.md) for the Jenkins 2.580.3/Java 21 baseline and HPI integrity checks. Install any dependencies listed in the exact HPI manifest; the current Jenkins core supplies the `@Symbol` API used by CloudAttack without an additional plugin runtime dependency. Provision the Community v1.1.0 executable on a dedicated agent and verify its version and SHA-256. Under **Manage Jenkins > Tools**, add a **CloudAttack Community CLI** installation using that absolute agent path, `1.1.0`, the verified digest, and an execution timeout.

Optionally add a named **CloudAttack Security Policy**. Start with `report-only`, minimum severity `HIGH`, incomplete-analysis `block`. Strict policy demonstrations should use a trusted `all` policy and synthetic insecure input. Keep baselines and exceptions outside the workspace.

## 2. Create a Freestyle job

1. Create a disposable Freestyle project and restrict it to the trusted agent label.
2. Add the appropriate example file to the job workspace, or check out this plugin repository as the test project.
3. Add **Build Steps > CloudAttack Security**.
4. Select the CLI installation, policy, input type, and workspace-relative path.
5. Save and build. The scanner runs through Jenkins `Launcher` on the agent; controller execution is rejected.

## 3. Run representative samples

| Input | Job input type | Expected result |
| --- | --- | --- |
| [`safe-plan.json`](../examples/terraform/safe-plan.json) | Terraform plan JSON | Complete analysis with zero findings; report-only gate passes. |
| [`restricted-role-inventory.json`](../examples/iam/restricted-role-inventory.json) | AWS IAM role inventory JSON | Complete role inventory analysis. |
| [`insecure-role-inventory.json`](../examples/iam/insecure-role-inventory.json) | AWS IAM role inventory JSON | Findings appear in the report; report-only policy allows the build. |
| [`incomplete-analysis-plan.json`](../examples/terraform/incomplete-analysis-plan.json) | Terraform plan JSON | Incomplete analysis is blocked under the default policy. |

The IAM input must be a role inventory object containing top-level `RoleDetailList` or `Roles`. A standalone IAM policy document is unsupported. To test Strict blocking, select a trusted `all` policy and run the insecure role sample; the engine's findings should block the gate. Do not change the saved policy or expected result to force a pass.

## 4. Inspect the result

Open the build's **CloudAttack Security** sidebar page. Check scan status, findings, gate decision and remediation. The build can be Jenkins `FAILURE` while still holding a complete valid assessment when a strict gate blocks. A missing report is not zero findings.

The build and project reports, JSON export, and SARIF export require `Item.READ`. The complete procedure for live export authorization, controller restart, report retention, and independent Linux agent/service restart is in [cross-platform qualification](cross-platform-qualification.md). These live owner checks are still outstanding; the Harness suite is automated evidence, not a substitute for them.

## Supported data and privacy

Terraform inputs are JSON plans produced by `terraform show -json`; the plugin does not execute Terraform. IAM input is role inventory JSON; standalone IAM policies are rejected. Use synthetic or authorized files only. Raw input, raw scanner output, credentials, agent paths and unredacted infrastructure evidence are not retained in reports. No cloud connection, telemetry or registration is required by the plugin during a scan.
