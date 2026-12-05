package io.jenkins.plugins.cloudattack;

import java.util.Objects;

/**
 * Resolved executable supplied by a future administrator-managed provider.
 * Job configuration must never create this value from an arbitrary path.
 */
public final class EngineInstallation {
    private final String administratorId;
    private final String executable;

    EngineInstallation(String administratorId, String executable) {
        this.administratorId = Objects.requireNonNull(administratorId, "administratorId");
        this.executable = Objects.requireNonNull(executable, "executable");
    }

    public String administratorId() {
        return administratorId;
    }

    public String executable() {
        return executable;
    }
}
