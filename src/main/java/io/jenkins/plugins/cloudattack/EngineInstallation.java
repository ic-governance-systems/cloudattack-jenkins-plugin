package io.jenkins.plugins.cloudattack;

import java.util.Locale;
import java.util.Objects;

/** Immutable administrator-managed engine identity resolved for one agent. */
public final class EngineInstallation {
    private final String administratorId;
    private final String executable;
    private final String expectedVersion;
    private final String expectedSha256;
    private final int timeoutSeconds;

    EngineInstallation(
            String administratorId,
            String executable,
            String expectedVersion,
            String expectedSha256,
            int timeoutSeconds) {
        this.administratorId = Objects.requireNonNull(administratorId, "administratorId");
        this.executable = Objects.requireNonNull(executable, "executable");
        this.expectedVersion = Objects.requireNonNull(expectedVersion, "expectedVersion");
        this.expectedSha256 =
                Objects.requireNonNull(expectedSha256, "expectedSha256").toLowerCase(Locale.ROOT);
        this.timeoutSeconds = timeoutSeconds;
    }

    public String administratorId() {
        return administratorId;
    }

    public String executable() {
        return executable;
    }

    public String expectedVersion() {
        return expectedVersion;
    }

    public String expectedSha256() {
        return expectedSha256;
    }

    public int timeoutSeconds() {
        return timeoutSeconds;
    }
}
