package io.jenkins.plugins.cloudattack;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class CloudAttackPolicyInstallationTest {
    @Test
    void acceptsTypedPolicyAndPinnedSources() {
        CloudAttackPolicyInstallation policy = new CloudAttackPolicyInstallation(
                "production",
                "/opt/cloudattack/policies",
                "new-or-changed",
                "CRITICAL",
                "block",
                "baseline.json",
                "a".repeat(64),
                "exceptions.json",
                "b".repeat(64));

        assertEquals("production", policy.getName());
        assertEquals("new-or-changed", policy.getMode());
        assertEquals("CRITICAL", policy.getMinimumSeverity());
        assertEquals("block", policy.getIncompleteAnalysis());
        assertEquals("baseline.json", policy.getBaselineFile());
        assertEquals("a".repeat(64), policy.getBaselineSha256());
        assertEquals("exceptions.json", policy.getExceptionsFile());
        assertEquals("b".repeat(64), policy.getExceptionsSha256());
    }

    @Test
    void rejectsUnsupportedValuesPathsAndUnpinnedFiles() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new CloudAttackPolicyInstallation(
                        "bad-mode", "/opt/policies", "ignore-all", "HIGH", "block", null, null, null, null));
        assertThrows(
                IllegalArgumentException.class,
                () -> new CloudAttackPolicyInstallation(
                        "bad-severity", "/opt/policies", "report-only", "INFO", "block", null, null, null, null));
        assertThrows(
                IllegalArgumentException.class,
                () -> new CloudAttackPolicyInstallation(
                        "bad-incomplete", "/opt/policies", "report-only", "HIGH", "allow", null, null, null, null));
        assertThrows(
                IllegalArgumentException.class,
                () -> new CloudAttackPolicyInstallation(
                        "relative", "policies", "report-only", "HIGH", "block", null, null, null, null));
        assertThrows(
                IllegalArgumentException.class,
                () -> new CloudAttackPolicyInstallation(
                        "traversal",
                        "/opt/policies",
                        "report-only",
                        "HIGH",
                        "block",
                        "../baseline.json",
                        "a".repeat(64),
                        null,
                        null));
        assertThrows(
                IllegalArgumentException.class,
                () -> new CloudAttackPolicyInstallation(
                        "unpinned",
                        "/opt/policies",
                        "report-only",
                        "HIGH",
                        "block",
                        "baseline.json",
                        null,
                        null,
                        null));
        assertThrows(
                IllegalArgumentException.class,
                () -> new CloudAttackPolicyInstallation(
                        "orphan-digest",
                        "/opt/policies",
                        "report-only",
                        "HIGH",
                        "block",
                        null,
                        "a".repeat(64),
                        null,
                        null));
    }
}
