package io.jenkins.plugins.cloudattack;

import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class LauncherEngineFixtureScriptTest {
    @Test
    void contradictoryLinuxFixtureEmitsSeverityTotalsThatDisagreeWithFindingCount() {
        String valid = LauncherEngineExecutorTest.fixtureScript(
                "1.1.0", "valid", 0, "complete", "report-only", "passed", 1, "HIGH", "block");
        String contradictory = LauncherEngineExecutorTest.fixtureScript(
                "1.1.0", "contradictory", 0, "complete", "report-only", "passed", 1, "HIGH", "block");
        String validSummary = "\"summary\":{\"total\":1,\"critical\":1,\"high\":0,\"medium\":0,\"low\":0}";
        String contradictorySummary = "\"summary\":{\"total\":1,\"critical\":1,\"high\":1,\"medium\":0,\"low\":0}";

        assertTrue(valid.contains(validSummary));
        assertTrue(contradictory.contains(contradictorySummary));
    }
}
