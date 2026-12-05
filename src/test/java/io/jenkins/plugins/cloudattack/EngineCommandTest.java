package io.jenkins.plugins.cloudattack;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class EngineCommandTest {
    @Test
    void createsStructuredTerraformPlanArguments() {
        EngineCommand command = EngineCommand.scan(
                EngineCommand.InputType.TERRAFORM_PLAN_JSON,
                WorkspaceRelativePath.of("out/plan.json"),
                EngineOutputFormat.SARIF);

        assertEquals(
                java.util.List.of("scan", "--terraform-plan", "out/plan.json", "--format", "sarif"),
                command.arguments());
    }

    @Test
    void createsStructuredIamArgumentsAndRejectsMutation() {
        EngineCommand command = EngineCommand.scan(
                EngineCommand.InputType.IAM_JSON, WorkspaceRelativePath.of("iam.json"), EngineOutputFormat.JSON);
        assertEquals(java.util.List.of("scan", "--input", "iam.json", "--format", "json"), command.arguments());
        assertThrows(
                UnsupportedOperationException.class, () -> command.arguments().add("--unsafe"));
    }
}
