# CloudAttack input examples and remaining Jenkins acceptance checks

These files are workspace-relative examples for the Jenkins **CloudAttack Security** build step. The IAM samples use the v1.1.0 role-inventory contract. The Terraform and incomplete-analysis files are copied unchanged from the verified `cloudattack-community` v1.1.0 tag; that engine repository remains read-only and no engine files or dependencies are included here.

## Supported input shapes

For **AWS IAM role inventory JSON**, pass an object containing a top-level `RoleDetailList` or `Roles` array. AWS IAM account authorization details output has this role-inventory shape. A standalone IAM policy document such as `{"Version":"2012-10-17","Statement":[...]}` is not supported; the engine returns `unsupported IAM input: expected RoleDetailList or Roles` (exit code 2). For Terraform, pass plan JSON produced by `terraform show -json`.

| Example | Jenkins input type | Expected result |
| --- | --- | --- |
| [`iam/restricted-role-inventory.json`](iam/restricted-role-inventory.json) | AWS IAM role inventory JSON | Complete analysis; intended to show no findings for a service-restricted role without inline policies. |
| [`iam/insecure-role-inventory.json`](iam/insecure-role-inventory.json) | AWS IAM role inventory JSON | Insecure demo inventory from the v1.1.0 engine examples; includes open trust and `iam:PassRole` risk. The owner reports two findings in the actual insecure-inventory demonstration. |
| [`terraform/safe-plan.json`](terraform/safe-plan.json) | Terraform plan JSON | Safe Lambda trust example; engine demo expects exit code 0. |
| [`terraform/incomplete-analysis-plan.json`](terraform/incomplete-analysis-plan.json) | Terraform plan JSON | Unknown critical IAM trust field. The v1.1.0 CLI test expects a visible unknown finding and fail-closed exit code 1. Jenkins must fail the build for incomplete analysis. |

The two Terraform files are sourced from the v1.1.0 engine repo's `demo/plans/safe-plan.json` and `internal/input/testdata/unknown-critical.json`. The incomplete-plan rejection expectation is covered by `internal/cli/scan_test.go::TestUnknownTerraformPlanFailsClosedWithReport`. The IAM insecure example is copied from the v1.1.0 `examples/iam.json`; the restricted inventory is a minimal role-inventory-shaped sample for Jenkins configuration.

To generate a plan from a synthetic Terraform directory, run `terraform plan -out=tfplan` and then `terraform show -json tfplan > plan.json`. The engine analyzes the plan JSON and does not execute Terraform or contact AWS.

## Jenkins setup for the two remaining tests

Run both tests on the same owner-verified Windows agent and v1.1.0 CLI installation used for the accepted IAM evidence.

1. Confirm the Jenkins administrator's **Manage Jenkins > Tools > CloudAttack Community CLI** entry uses the manually provisioned executable path on agent `cloudattack-agent-01`, expected version `1.1.0`, the verified executable SHA-256, and the approved timeout. Keep the executable in its protected administrator-managed directory; use **Node Tool Locations** if this agent has a node-specific path.
2. Create a Freestyle job (or a separate job for each test), check out the plugin repository so the `examples/` files are in the workspace, and enable **Restrict where this project can be run** with label `cloudattack-agent-01`.
3. Add the **CloudAttack Security** build step. Select the existing administrator-managed installation and **Terraform plan JSON**.
4. For the valid Terraform-plan test, set **Input path** to `examples/terraform/safe-plan.json`, save, then run the job. The safe demo plan should complete with engine version `1.1.0`, complete analysis, zero findings, report-only mode, passed gate, exit code `0`, and Jenkins **SUCCESS**.
5. For incomplete-analysis rejection, change **Input path** to `examples/terraform/incomplete-analysis-plan.json`, save, and run the job. Expect Jenkins **FAILURE**. The v1.1.0 CLI's test oracle is exit code `1`, a high-severity finding classified `unknown`, and a fail-closed result. Confirm the plugin reports incomplete analysis and does not record a passing scan.
6. Retain the Jenkins build log's sanitized status fields and the job configuration for acceptance evidence. Do not archive raw IAM inventories, plan files, or full reports from production infrastructure.

The accepted owner runtime evidence for restricted/insecure IAM scans, controller rejection, and unsupported standalone-policy rejection is recorded in [`../docs/roadmap.md`](../docs/roadmap.md). Do not rerun those successful demonstrations as part of the remaining acceptance work.
