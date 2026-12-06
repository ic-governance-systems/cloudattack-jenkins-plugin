package io.jenkins.plugins.cloudattack;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import org.junit.jupiter.api.Test;

class EngineCommandTest {
    @Test
    void createsStructuredTerraformPlanArgumentsWithDefaultPolicy() {
        EngineCommand command = EngineCommand.scan(
                EngineCommand.InputType.TERRAFORM_PLAN_JSON,
                WorkspaceRelativePath.of("out/plan.json"),
                EngineOutputFormat.JSON,
                EnginePolicy.defaults());

        assertEquals(
                List.of(
                        "scan",
                        "--terraform-plan",
                        "out/plan.json",
                        "--format",
                        "json",
                        "--config",
                        "/agent/tmp/cloudattack-policy.yml",
                        "--mode",
                        "report-only",
                        "--minimum-severity",
                        "high",
                        "--incomplete-analysis",
                        "block",
                        "--redact-sensitive=true"),
                command.arguments("/agent/tmp/cloudattack-policy.yml", null, null));
    }

    @Test
    void createsStructuredIamArgumentsAndRejectsMutation() {
        EngineCommand command = EngineCommand.scan(
                EngineCommand.InputType.IAM_JSON,
                WorkspaceRelativePath.of("iam.json"),
                EngineOutputFormat.JSON,
                EnginePolicy.defaults());
        List<String> args = command.arguments("/agent/tmp/policy.yml", null, null);

        assertEquals(
                List.of(
                        "scan",
                        "--input",
                        "iam.json",
                        "--format",
                        "json",
                        "--config",
                        "/agent/tmp/policy.yml",
                        "--mode",
                        "report-only",
                        "--minimum-severity",
                        "high",
                        "--incomplete-analysis",
                        "block",
                        "--redact-sensitive=true"),
                args);
        assertThrows(UnsupportedOperationException.class, () -> args.add("--unsafe"));
    }

    @Test
    void addsTypedPolicyAndPinnedSourcesAsDistinctArguments() {
        EnginePolicy policy = new EnginePolicy(
                "production",
                "/opt/cloudattack/policies",
                EnginePolicy.Mode.NEW_OR_CHANGED,
                EnginePolicy.Severity.CRITICAL,
                EnginePolicy.IncompleteAnalysis.BLOCK,
                "baseline.json",
                "a".repeat(64),
                "exceptions.json",
                "b".repeat(64));
        EngineCommand command = EngineCommand.scan(
                EngineCommand.InputType.IAM_JSON,
                WorkspaceRelativePath.of("policies/iam.json"),
                EngineOutputFormat.JSON,
                policy);

        assertEquals(
                List.of(
                        "scan",
                        "--input",
                        "policies/iam.json",
                        "--format",
                        "json",
                        "--config",
                        "C:\\agent\\temp\\policy.yml",
                        "--mode",
                        "new-or-changed",
                        "--minimum-severity",
                        "critical",
                        "--incomplete-analysis",
                        "block",
                        "--redact-sensitive=true",
                        "--baseline",
                        "C:\\policy\\baseline.json",
                        "--exceptions",
                        "C:\\policy\\exceptions.json"),
                command.arguments(
                        "C:\\agent\\temp\\policy.yml", "C:\\policy\\baseline.json", "C:\\policy\\exceptions.json"));
    }

    @Test
    void rejectsRelativeAndControlCharacterPolicyPaths() {
        EngineCommand command = EngineCommand.scan(
                EngineCommand.InputType.IAM_JSON,
                WorkspaceRelativePath.of("iam.json"),
                EngineOutputFormat.JSON,
                EnginePolicy.defaults());

        assertThrows(IllegalArgumentException.class, () -> command.arguments("relative.yml", null, null));
        assertThrows(IllegalArgumentException.class, () -> command.arguments("/tmp/policy\n.yml", null, null));
    }
}
