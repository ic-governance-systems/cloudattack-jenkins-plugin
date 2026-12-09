# CloudAttack input examples and accepted Jenkins checks

New users: start with [installation](../docs/installation.md), then follow the [first-scan quickstart](../docs/quickstart.md). This repository has not received official Jenkins Update Center approval; use only a reviewed candidate HPI with its verification files.

These files are workspace-relative examples for the Jenkins **CloudAttack Security** build step. The IAM samples use the v1.1.0 role-inventory contract. The Terraform and incomplete-analysis files are copied unchanged from the verified `cloudattack-community` v1.1.0 tag; that engine repository remains read-only and no engine files or dependencies are included here.

## Supported input shapes

For **AWS IAM role inventory JSON**, pass an object containing a top-level `RoleDetailList` or `Roles` array. AWS IAM account authorization details output has this role-inventory shape. A standalone IAM policy document such as `{"Version":"2012-10-17","Statement":[...]}` is not supported; the engine returns `unsupported IAM input: expected RoleDetailList or Roles` (exit code 2). For Terraform, pass plan JSON produced by `terraform show -json`.

| Example | Jenkins input type | Expected result |
| --- | --- | --- |
| [`iam/restricted-role-inventory.json`](iam/restricted-role-inventory.json) | AWS IAM role inventory JSON | Complete analysis; intended to show no findings for a service-restricted role without inline policies. |
| [`iam/insecure-role-inventory.json`](iam/insecure-role-inventory.json) | AWS IAM role inventory JSON | Insecure demo inventory from the v1.1.0 engine examples; includes open trust and `iam:PassRole` risk. The owner reports two findings in the actual insecure-inventory demonstration. |
| [`terraform/safe-plan.json`](terraform/safe-plan.json) | Terraform plan JSON | Owner Jenkins build 10: complete analysis, zero findings, report-only, passed, exit code 0; Jenkins **SUCCESS**. |
| [`terraform/incomplete-analysis-plan.json`](terraform/incomplete-analysis-plan.json) | Terraform plan JSON | Owner Jenkins build 11: incomplete analysis, one finding, blocked, exit code 1; Jenkins **FAILURE**, as expected. |

The two Terraform files are sourced from the v1.1.0 engine repo's `demo/plans/safe-plan.json` and `internal/input/testdata/unknown-critical.json`. The incomplete-plan rejection expectation is covered by `internal/cli/scan_test.go::TestUnknownTerraformPlanFailsClosedWithReport`. The IAM insecure example is copied from the v1.1.0 `examples/iam.json`; the restricted inventory is a minimal role-inventory-shaped sample for Jenkins configuration.

To generate a plan from a synthetic Terraform directory, run `terraform plan -out=tfplan` and then `terraform show -json tfplan > plan.json`. The engine analyzes the plan JSON and does not execute Terraform or contact AWS.

## Administrator-managed policy

Under **Manage Jenkins > Tools**, an administrator can add a named **CloudAttack Security Policy**. Select a gate mode (`report-only`, `new-or-changed` or `all`), minimum severity and incomplete-analysis behavior. Incomplete analysis blocks by default. A job selects one of these named policies; jobs saved before CAJ3 keep the built-in `report-only`/`high`/`block` policy until an administrator or job configurator chooses another policy.

Optional baseline and exception inputs are file names inside a trusted directory on each eligible agent, not workspace paths. Configure each file's SHA-256 in the policy installation. Jenkins verifies the hash on the assigned agent before passing the source to CloudAttack. The engine validates the JSON; exception entries require a reason and future RFC3339 expiry, and invalid/expired exceptions fail the scan. Keep these files out of pull-request workspaces and make the directory writable only to trusted administrators. The plugin passes an explicit policy config and flags, so a workspace `.cloudattack.yml` cannot silently change the selected Jenkins policy.

## Recorded Jenkins acceptance

The six CAJ2 runtime cases are complete. The Terraform cases used the owner-verified v1.1.0 CLI on `cloudattack-agent-01`, with the same administrator-managed tool installation and the **Terraform plan JSON** job input type used by the sample paths above.

Build 10 recorded `execution=completed`, `analysis=complete`, `findings=0`, `policyMode=report-only`, `gateDecision=passed`, `exitCode=0`, Jenkins **SUCCESS**. Build 11 recorded `execution=incomplete`, `analysis=incomplete`, `findings=1`, `policyMode=report-only`, `gateDecision=blocked`, `exitCode=1`, Jenkins **FAILURE**. The latter is the expected fail-closed outcome. These runs are not being repeated for CAJ2 closeout.

The complete runtime and CI acceptance record is in [`../docs/roadmap.md`](../docs/roadmap.md). The example files remain available for future jobs and for diagnosis if a regression is reported.

## Cross-platform integration fixtures

Test-only copies of the pinned Community v1.1.0 `demo/plans/safe-plan.json`, `demo/plans/trust-plan.json`, `internal/input/testdata/unknown-critical.json` and `internal/input/testdata/malformed.json` are stored under `src/test/resources/io/jenkins/plugins/cloudattack/real-engine-terraform-*.json`. The hosted test workflow checks out the matching source revision `5862f5a61ca865170a2fca8566a32d114ba90e97`, builds the real CLI, and scans these files through Jenkins Test Harness remote agents on Linux and Windows. These test fixtures are not installed as production examples and are not included in the HPI.

See [`../docs/cross-platform-qualification.md`](../docs/cross-platform-qualification.md) for the evidence matrix and one consolidated owner procedure, including the remaining Linux live-agent and CAJ4 dashboard/export/access checks.

## View and export a Jenkins report

After saving a job with a CloudAttack build step, open a completed or failed build and choose **CloudAttack Security** in the build sidebar. Select an individual scan if a build has multiple CloudAttack steps. The page distinguishes complete zero-finding scans, complete reports with findings, blocked gates, incomplete analysis and scanner/configuration errors. Use the severity selector and search field to filter the retained finding details. A build with no stored CloudAttack report displays **No CloudAttack report available**; report absence does not by itself establish whether a scan was attempted and never means zero findings.

The build report provides **Download redacted JSON** and **Download SARIF 2.1.0** links. Readers need Jenkins `Item.READ` permission for the build. The **CloudAttack Security** project sidebar entry summarizes the newest 30 builds, links to build reports and labels the latest complete assessment as historical when a newer build is missing, incomplete or failed. It compares trends only when input type, policy, gate settings and engine version match. The reports intentionally omit source locations and infrastructure evidence. See [`../docs/report-schema.md`](../docs/report-schema.md) for export fields and limitations.
