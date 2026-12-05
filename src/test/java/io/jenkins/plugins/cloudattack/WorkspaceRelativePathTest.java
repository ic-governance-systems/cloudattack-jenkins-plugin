package io.jenkins.plugins.cloudattack;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class WorkspaceRelativePathTest {
    @Test
    void acceptsAndNormalizesWorkspaceRelativePaths() {
        assertEquals(
                "terraform/plan.json",
                WorkspaceRelativePath.of("terraform\\plan.json").value());
    }

    @Test
    void rejectsAbsoluteTraversalAndEmptyPaths() {
        assertThrows(IllegalArgumentException.class, () -> WorkspaceRelativePath.of(null));
        assertThrows(IllegalArgumentException.class, () -> WorkspaceRelativePath.of(""));
        assertThrows(IllegalArgumentException.class, () -> WorkspaceRelativePath.of("../secret.json"));
        assertThrows(IllegalArgumentException.class, () -> WorkspaceRelativePath.of("folder/../secret.json"));
        assertThrows(IllegalArgumentException.class, () -> WorkspaceRelativePath.of("C:\\temp\\plan.json"));
        assertThrows(IllegalArgumentException.class, () -> WorkspaceRelativePath.of("/tmp/plan.json"));
        assertThrows(IllegalArgumentException.class, () -> WorkspaceRelativePath.of("--help"));
        assertThrows(IllegalArgumentException.class, () -> WorkspaceRelativePath.of("folder/plan.json:stream"));
        assertThrows(IllegalArgumentException.class, () -> WorkspaceRelativePath.of("CON.txt"));
    }
}
