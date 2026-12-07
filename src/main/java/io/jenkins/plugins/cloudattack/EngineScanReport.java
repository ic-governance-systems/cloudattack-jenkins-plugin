package io.jenkins.plugins.cloudattack;

import java.util.List;

/** Validated, allowlisted in-memory view of a CloudAttack schema 1.2 report. */
final class EngineScanReport {
    private final String engineVersion;
    private final String analysisStatus;
    private final String gateMode;
    private final String minimumSeverity;
    private final String gateDecision;
    private final int findingCount;
    private final int criticalCount;
    private final int highCount;
    private final int mediumCount;
    private final int lowCount;
    private final List<Finding> findings;
    private final int omittedFindingCount;

    EngineScanReport(
            String engineVersion,
            String analysisStatus,
            String gateMode,
            String minimumSeverity,
            String gateDecision,
            int findingCount,
            int criticalCount,
            int highCount,
            int mediumCount,
            int lowCount,
            List<Finding> findings,
            int omittedFindingCount) {
        this.engineVersion = engineVersion;
        this.analysisStatus = analysisStatus;
        this.gateMode = gateMode;
        this.minimumSeverity = minimumSeverity;
        this.gateDecision = gateDecision;
        this.findingCount = findingCount;
        this.criticalCount = criticalCount;
        this.highCount = highCount;
        this.mediumCount = mediumCount;
        this.lowCount = lowCount;
        this.findings = List.copyOf(findings);
        this.omittedFindingCount = omittedFindingCount;
    }

    String engineVersion() {
        return engineVersion;
    }

    String analysisStatus() {
        return analysisStatus;
    }

    String gateMode() {
        return gateMode;
    }

    String minimumSeverity() {
        return minimumSeverity;
    }

    String gateDecision() {
        return gateDecision;
    }

    int findingCount() {
        return findingCount;
    }

    int criticalCount() {
        return criticalCount;
    }

    int highCount() {
        return highCount;
    }

    int mediumCount() {
        return mediumCount;
    }

    int lowCount() {
        return lowCount;
    }

    List<Finding> findings() {
        return findings;
    }

    int omittedFindingCount() {
        return omittedFindingCount;
    }

    static final class Finding {
        private final String ruleId;
        private final String stableFindingId;
        private final String severity;
        private final String title;
        private final String changeClassification;
        private final String riskImpact;
        private final String gateOutcome;
        private final String remediation;

        Finding(
                String ruleId,
                String stableFindingId,
                String severity,
                String title,
                String changeClassification,
                String riskImpact,
                String gateOutcome,
                String remediation) {
            this.ruleId = ruleId;
            this.stableFindingId = stableFindingId;
            this.severity = severity;
            this.title = title;
            this.changeClassification = changeClassification;
            this.riskImpact = riskImpact;
            this.gateOutcome = gateOutcome;
            this.remediation = remediation;
        }

        String ruleId() {
            return ruleId;
        }

        String stableFindingId() {
            return stableFindingId;
        }

        String severity() {
            return severity;
        }

        String title() {
            return title;
        }

        String changeClassification() {
            return changeClassification;
        }

        String riskImpact() {
            return riskImpact;
        }

        String gateOutcome() {
            return gateOutcome;
        }

        String remediation() {
            return remediation;
        }
    }
}
