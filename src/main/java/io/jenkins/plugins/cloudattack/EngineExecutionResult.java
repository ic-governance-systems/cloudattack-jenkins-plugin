package io.jenkins.plugins.cloudattack;

/** Safe summary of a future agent-side execution, without captured raw output. */
public final class EngineExecutionResult {
    public enum Status {
        COMPLETED,
        GATE_BLOCKED,
        EXECUTION_ERROR,
        TIMED_OUT,
        CANCELLED
    }

    private final Status status;
    private final int exitCode;
    private final boolean outputTruncated;

    public EngineExecutionResult(Status status, int exitCode, boolean outputTruncated) {
        this.status = status;
        this.exitCode = exitCode;
        this.outputTruncated = outputTruncated;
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
}
