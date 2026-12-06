package io.jenkins.plugins.cloudattack;

import java.util.Locale;

/** Administrator-selected policy controls passed as fixed, typed CLI arguments. */
final class EnginePolicy {
    enum Mode {
        REPORT_ONLY("report-only"),
        NEW_OR_CHANGED("new-or-changed"),
        ALL("all");

        private final String cliValue;

        Mode(String cliValue) {
            this.cliValue = cliValue;
        }

        String cliValue() {
            return cliValue;
        }

        static Mode parse(String value) {
            for (Mode mode : values()) {
                if (mode.cliValue.equals(value)) {
                    return mode;
                }
            }
            throw new IllegalArgumentException("Select report-only, new-or-changed, or all.");
        }
    }

    enum Severity {
        LOW,
        MEDIUM,
        HIGH,
        CRITICAL;

        String cliValue() {
            return name().toLowerCase(Locale.ROOT);
        }

        static Severity parse(String value) {
            try {
                return value == null ? HIGH : valueOf(value.trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Select low, medium, high, or critical.");
            }
        }
    }

    enum IncompleteAnalysis {
        BLOCK("block"),
        REPORT("report");

        private final String cliValue;

        IncompleteAnalysis(String cliValue) {
            this.cliValue = cliValue;
        }

        String cliValue() {
            return cliValue;
        }

        static IncompleteAnalysis parse(String value) {
            for (IncompleteAnalysis policy : values()) {
                if (policy.cliValue.equals(value)) {
                    return policy;
                }
            }
            throw new IllegalArgumentException("Select block or report.");
        }
    }

    private final String name;
    private final String policyDirectory;
    private final Mode mode;
    private final Severity minimumSeverity;
    private final IncompleteAnalysis incompleteAnalysis;
    private final String baselineFile;
    private final String baselineSha256;
    private final String exceptionsFile;
    private final String exceptionsSha256;

    EnginePolicy(
            String name,
            String policyDirectory,
            Mode mode,
            Severity minimumSeverity,
            IncompleteAnalysis incompleteAnalysis,
            String baselineFile,
            String baselineSha256,
            String exceptionsFile,
            String exceptionsSha256) {
        this.name = name;
        this.policyDirectory = policyDirectory;
        this.mode = mode;
        this.minimumSeverity = minimumSeverity;
        this.incompleteAnalysis = incompleteAnalysis;
        this.baselineFile = baselineFile;
        this.baselineSha256 = baselineSha256;
        this.exceptionsFile = exceptionsFile;
        this.exceptionsSha256 = exceptionsSha256;
    }

    static EnginePolicy defaults() {
        return new EnginePolicy(
                "Built-in defaults",
                null,
                Mode.REPORT_ONLY,
                Severity.HIGH,
                IncompleteAnalysis.BLOCK,
                null,
                null,
                null,
                null);
    }

    String name() {
        return name;
    }

    String policyDirectory() {
        return policyDirectory;
    }

    Mode mode() {
        return mode;
    }

    Severity minimumSeverity() {
        return minimumSeverity;
    }

    IncompleteAnalysis incompleteAnalysis() {
        return incompleteAnalysis;
    }

    String baselineFile() {
        return baselineFile;
    }

    String baselineSha256() {
        return baselineSha256;
    }

    String exceptionsFile() {
        return exceptionsFile;
    }

    String exceptionsSha256() {
        return exceptionsSha256;
    }
}
