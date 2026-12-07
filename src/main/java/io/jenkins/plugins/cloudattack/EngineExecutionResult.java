package io.jenkins.plugins.cloudattack;

/** Sanitized result metadata and an allowlisted validated report; raw scanner output is never retained. */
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
    private final String diagnosticCode;
    private final EngineScanReport report;

    public EngineExecutionResult(Status status, int exitCode, boolean outputTruncated) {
        this(status, exitCode, outputTruncated, -1, "", "", "", "", "", null);
    }

    public EngineExecutionResult(Status status, int exitCode, boolean outputTruncated, String diagnosticCode) {
        this(status, exitCode, outputTruncated, -1, "", "", "", "", diagnosticCode, null);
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
        this(
                status,
                exitCode,
                outputTruncated,
                findingCount,
                engineVersion,
                analysisStatus,
                gateMode,
                gateDecision,
                "",
                null);
    }

    EngineExecutionResult(
            Status status,
            int exitCode,
            boolean outputTruncated,
            int findingCount,
            String engineVersion,
            String analysisStatus,
            String gateMode,
            String gateDecision,
            EngineScanReport report) {
        this(
                status,
                exitCode,
                outputTruncated,
                findingCount,
                engineVersion,
                analysisStatus,
                gateMode,
                gateDecision,
                "",
                report);
    }

    private EngineExecutionResult(
            Status status,
            int exitCode,
            boolean outputTruncated,
            int findingCount,
            String engineVersion,
            String analysisStatus,
            String gateMode,
            String gateDecision,
            String diagnosticCode,
            EngineScanReport report) {
        this.status = status;
        this.exitCode = exitCode;
        this.outputTruncated = outputTruncated;
        this.findingCount = findingCount;
        this.engineVersion = engineVersion;
        this.analysisStatus = analysisStatus;
        this.gateMode = gateMode;
        this.gateDecision = gateDecision;
        this.diagnosticCode = diagnosticCode == null ? "" : diagnosticCode;
        this.report = report;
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

    /** A fixed, sanitized reason code; raw engine diagnostics are never retained. */
    public String diagnosticCode() {
        return diagnosticCode;
    }

    /** Validated and allowlisted engine fields; null when no valid report was produced. */
    EngineScanReport report() {
        return report;
    }
}
