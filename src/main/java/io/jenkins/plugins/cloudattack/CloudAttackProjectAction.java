package io.jenkins.plugins.cloudattack;

import hudson.model.AbstractProject;
import hudson.model.Action;
import hudson.model.Item;
import hudson.model.Result;
import hudson.model.Run;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import org.kohsuke.stapler.Stapler;
import org.kohsuke.stapler.StaplerProxy;
import org.kohsuke.stapler.StaplerRequest2;

/** Bounded, request-time project summary; it does not index or retain build history. */
public final class CloudAttackProjectAction implements Action, StaplerProxy {
    public static final int MAX_RECENT_BUILDS = 30;
    private static final int MAX_REGRESSIONS = 20;
    private final AbstractProject<?, ?> project;

    CloudAttackProjectAction(AbstractProject<?, ?> project) {
        this.project = project;
    }

    @Override
    public Object getTarget() {
        checkRead();
        return this;
    }

    @Override
    public String getIconFileName() {
        return project.hasPermission(Item.READ) ? "symbol-bar-chart" : null;
    }

    @Override
    public String getDisplayName() {
        return "CloudAttack Security";
    }

    @Override
    public String getUrlName() {
        return "cloudattack-security";
    }

    public Dashboard getDashboard() {
        checkRead();
        List<HistoryEntry> entries = new ArrayList<>();
        int inspected = 0;
        for (Run<?, ?> build : project.getBuilds()) {
            if (inspected++ >= MAX_RECENT_BUILDS) {
                break;
            }
            CloudAttackRunAction action = build.getAction(CloudAttackRunAction.class);
            List<CloudAttackRunAction.ScanRecord> scans = action == null ? List.of() : action.getScans();
            CloudAttackRunAction.ScanRecord latest = scans.isEmpty() ? null : scans.get(scans.size() - 1);
            entries.add(new HistoryEntry(build, latest));
        }
        HistoryEntry latestBuild = entries.isEmpty() ? null : entries.get(0);
        HistoryEntry latestScan =
                entries.stream().filter(HistoryEntry::hasScan).findFirst().orElse(null);
        HistoryEntry latestAssessment = entries.stream()
                .filter(HistoryEntry::hasCompleteAssessment)
                .findFirst()
                .orElse(null);
        List<TrendPoint> trend = buildTrend(entries, latestAssessment);
        List<Regression> regressions = findRegressions(entries, latestAssessment);
        return new Dashboard(entries, latestBuild, latestScan, latestAssessment, trend, regressions, inspected);
    }

    private void checkRead() {
        project.checkPermission(Item.READ);
    }

    private static List<TrendPoint> buildTrend(List<HistoryEntry> entries, HistoryEntry reference) {
        if (reference == null) {
            return List.of();
        }
        List<TrendPoint> points = new ArrayList<>();
        for (HistoryEntry entry : entries) {
            if (entry.hasCompleteAssessment() && sameComparison(reference.scan, entry.scan)) {
                points.add(new TrendPoint(entry, entry.scan));
            }
        }
        return List.copyOf(points);
    }

    private static List<Regression> findRegressions(List<HistoryEntry> entries, HistoryEntry reference) {
        if (reference == null) {
            return List.of();
        }
        List<Regression> regressions = new ArrayList<>();
        for (HistoryEntry entry : entries) {
            if (!entry.hasCompleteAssessment() || !sameComparison(reference.scan, entry.scan)) {
                continue;
            }
            for (CloudAttackRunAction.FindingRecord finding : entry.scan.getFindings()) {
                if ("introduced".equals(finding.getChangeClassification())
                        || "materially_worsened".equals(finding.getRiskImpact())) {
                    regressions.add(new Regression(entry, finding));
                    if (regressions.size() == MAX_REGRESSIONS) {
                        return List.copyOf(regressions);
                    }
                }
            }
        }
        return List.copyOf(regressions);
    }

    private static boolean sameComparison(
            CloudAttackRunAction.ScanRecord first, CloudAttackRunAction.ScanRecord second) {
        return Objects.equals(first.getInputType(), second.getInputType())
                && Objects.equals(first.getPolicyName(), second.getPolicyName())
                && Objects.equals(first.getGateMode(), second.getGateMode())
                && Objects.equals(first.getMinimumSeverity(), second.getMinimumSeverity())
                && Objects.equals(first.getEngineVersion(), second.getEngineVersion());
    }

    public static final class Dashboard {
        private final List<HistoryEntry> entries;
        private final HistoryEntry latestBuild;
        private final HistoryEntry latestScan;
        private final HistoryEntry latestAssessment;
        private final List<TrendPoint> trend;
        private final List<Regression> regressions;
        private final int inspectedBuildCount;

        private Dashboard(
                List<HistoryEntry> entries,
                HistoryEntry latestBuild,
                HistoryEntry latestScan,
                HistoryEntry latestAssessment,
                List<TrendPoint> trend,
                List<Regression> regressions,
                int inspectedBuildCount) {
            this.entries = List.copyOf(entries);
            this.latestBuild = latestBuild;
            this.latestScan = latestScan;
            this.latestAssessment = latestAssessment;
            this.trend = trend;
            this.regressions = regressions;
            this.inspectedBuildCount = inspectedBuildCount;
        }

        public List<HistoryEntry> getEntries() {
            return entries;
        }

        public HistoryEntry getLatestScan() {
            return latestScan;
        }

        public HistoryEntry getLatestBuild() {
            return latestBuild;
        }

        public HistoryEntry getLatestAssessment() {
            return latestAssessment;
        }

        public List<TrendPoint> getTrend() {
            return trend;
        }

        public List<Regression> getRegressions() {
            return regressions;
        }

        public int getInspectedBuildCount() {
            return Math.min(inspectedBuildCount, MAX_RECENT_BUILDS);
        }

        public boolean isHistoryTruncated() {
            return inspectedBuildCount > MAX_RECENT_BUILDS;
        }
    }

    public static final class HistoryEntry {
        private final int buildNumber;
        private final String buildUrl;
        private final String buildResult;
        private final CloudAttackRunAction.ScanRecord scan;

        private HistoryEntry(Run<?, ?> build, CloudAttackRunAction.ScanRecord scan) {
            this.buildNumber = build.getNumber();
            StaplerRequest2 request = Stapler.getCurrentRequest2();
            String contextPath = request == null ? "" : request.getContextPath();
            this.buildUrl = contextPath + "/" + build.getUrl() + (scan == null ? "" : "cloudattack/");
            Result result = build.getResult();
            this.buildResult = result == null ? "RUNNING" : result.toString();
            this.scan = scan;
        }

        public int getBuildNumber() {
            return buildNumber;
        }

        public String getBuildUrl() {
            return buildUrl;
        }

        public String getBuildResult() {
            return buildResult;
        }

        public String getStatusLabel() {
            return scan == null ? "No CloudAttack report available" : scan.getStatusLabel();
        }

        public String getPolicyName() {
            return scan == null ? "" : scan.getPolicyName();
        }

        public String getAnalysisStatus() {
            return scan == null ? "" : scan.getAnalysisStatus();
        }

        public String getGateDecision() {
            return scan == null ? "" : scan.getGateDecision();
        }

        public String getEngineVersion() {
            return scan == null ? "" : scan.getEngineVersion();
        }

        public String getInputType() {
            return scan == null ? "" : scan.getInputType();
        }

        public int getCriticalCount() {
            return scan == null ? 0 : scan.getCriticalCount();
        }

        public int getHighCount() {
            return scan == null ? 0 : scan.getHighCount();
        }

        public int getMediumCount() {
            return scan == null ? 0 : scan.getMediumCount();
        }

        public int getLowCount() {
            return scan == null ? 0 : scan.getLowCount();
        }

        public boolean hasScan() {
            return scan != null;
        }

        public boolean hasCompleteAssessment() {
            return scan != null && scan.isCompleteAssessment();
        }
    }

    public static final class TrendPoint {
        private final HistoryEntry entry;
        private final CloudAttackRunAction.ScanRecord scan;

        private TrendPoint(HistoryEntry entry, CloudAttackRunAction.ScanRecord scan) {
            this.entry = entry;
            this.scan = scan;
        }

        public HistoryEntry getEntry() {
            return entry;
        }

        public int getCriticalCount() {
            return scan.getCriticalCount();
        }

        public int getHighCount() {
            return scan.getHighCount();
        }

        public int getMediumCount() {
            return scan.getMediumCount();
        }

        public int getLowCount() {
            return scan.getLowCount();
        }
    }

    public static final class Regression {
        private final HistoryEntry entry;
        private final CloudAttackRunAction.FindingRecord finding;

        private Regression(HistoryEntry entry, CloudAttackRunAction.FindingRecord finding) {
            this.entry = entry;
            this.finding = finding;
        }

        public HistoryEntry getEntry() {
            return entry;
        }

        public CloudAttackRunAction.FindingRecord getFinding() {
            return finding;
        }
    }
}
