package io.jenkins.plugins.cloudattack;

/** Sanitized result metadata; findings and raw scanner output are never retained here. */
public final class EngineExecutionResult {
    public enum Status {
        COMPLETED,
        GATE_BLOCKED,
        INCOMPLETE_ANALYSIS,
        EXECUTION_ERROR,
        TIMED_OUT
    }

    private final Status status;
    private final int exitCode;
    private final boolean outputTruncated;
    private final int findingCount;
    private final String engineVersion;
    private final String analysisStatus;
    private final String gateMode;
    private final String gateDecision;

    public EngineExecutionResult(Status status, int exitCode, boolean outputTruncated) {
        this(status, exitCode, outputTruncated, -1, "", "", "", "");
    }

    public EngineExecutionResult(
            Status status,
            int exitCode,
            boolean outputTruncated,
            int findingCount,
            String engineVersion,
            String analysisStatus,
            String gateMode,
            String gateDecision) {
        this.status = status;
        this.exitCode = exitCode;
        this.outputTruncated = outputTruncated;
        this.findingCount = findingCount;
        this.engineVersion = engineVersion;
        this.analysisStatus = analysisStatus;
        this.gateMode = gateMode;
        this.gateDecision = gateDecision;
    }

    public Status status() {
        return status;
    }

    public int exitCode() {
        return exitCode;
    }

    public boolean outputTruncated() {
        return outputTruncated;
    }

    /** -1 means the scanner process did not return an exit code. */
    public int findingCount() {
        return findingCount;
    }

    public String engineVersion() {
        return engineVersion;
    }

    public String analysisStatus() {
        return analysisStatus;
    }

    public String gateMode() {
        return gateMode;
    }

    public String gateDecision() {
        return gateDecision;
    }
}
