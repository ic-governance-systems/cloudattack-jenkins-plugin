package io.jenkins.plugins.cloudattack;

import hudson.model.Action;
import hudson.model.Item;
import hudson.model.Run;
import java.io.IOException;
import java.io.Serial;
import java.io.Serializable;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import org.kohsuke.stapler.Stapler;
import org.kohsuke.stapler.StaplerProxy;
import org.kohsuke.stapler.StaplerRequest2;
import org.kohsuke.stapler.StaplerResponse2;

/** Safe, bounded report records stored with the Jenkins build that produced them. */
public final class CloudAttackRunAction implements Action, jenkins.model.RunAction2, StaplerProxy {
    @Serial
    private static final long serialVersionUID = 1L;

    public static final int MAX_SCANS_PER_BUILD = 20;
    public static final int MAX_FINDINGS_PER_SCAN = 100;
    private static final int PAGE_SIZE = 25;
    private static final String JSON_SCHEMA = "cloudattack-jenkins-report/v1";
    private static final String SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0-rtm.5.json";
    private static final Pattern DISPLAY_ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}");
    private static final Pattern SECRET_ASSIGNMENT =
            Pattern.compile("(?i)\\b(password|secret|token|access[_-]?key|client[_-]?secret)\\b\\s*[:=]\\s*[^\\s,;]+");
    private static final Pattern AWS_ARN = Pattern.compile("(?i)arn:[a-z0-9-]+:[^\\s<>\\\"']+");
    private static final Pattern AWS_ACCOUNT = Pattern.compile("(?<![0-9])[0-9]{12}(?![0-9])");
    private static final Pattern ACCESS_KEY = Pattern.compile("\\b(?:AKIA|ASIA)[A-Z0-9]{16}\\b");
    private static final Pattern COMMON_TOKEN = Pattern.compile(
            "(?i)\\b(?:gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\\b");
    private static final Pattern URL_CREDENTIAL = Pattern.compile("(?i)(://[^:/@\\s]+:)[^@/\\s]+(@)");
    private static final Set<String> SEVERITIES = Set.of("CRITICAL", "HIGH", "MEDIUM", "LOW", "OTHER");
    private static final Set<String> CHANGE_CLASSIFICATIONS =
            Set.of("introduced", "changed", "resolved", "unchanged", "unknown");
    private static final Set<String> RISK_IMPACTS =
            Set.of("introduced", "materially_worsened", "reduced", "unchanged", "context_only", "resolved", "unknown");
    private static final Set<String> GATE_OUTCOMES = Set.of("reported", "non_blocking", "excepted", "blocked");

    private List<ScanRecord> scans = new ArrayList<>();
    private int omittedScanCount;
    private transient Run<?, ?> run;

    public CloudAttackRunAction() {}

    @Override
    public void onAttached(Run<?, ?> run) {
        this.run = run;
    }

    @Override
    public synchronized void onLoad(Run<?, ?> run) {
        this.run = run;
        if (scans == null) {
            scans = new ArrayList<>();
        }
    }

    @Override
    public Object getTarget() {
        checkRead();
        return this;
    }

    @Override
    public String getIconFileName() {
        return run != null && run.hasPermission(Item.READ) ? "symbol-shield-checkmark" : null;
    }

    @Override
    public String getDisplayName() {
        return "CloudAttack Security";
    }

    @Override
    public String getUrlName() {
        return "cloudattack";
    }

    public synchronized List<ScanRecord> getScans() {
        checkRead();
        return List.copyOf(scans);
    }

    public synchronized int getOmittedScanCount() {
        checkRead();
        return omittedScanCount;
    }

    public synchronized DashboardPage getDashboard() {
        checkRead();
        StaplerRequest2 request = Stapler.getCurrentRequest2();
        List<ScanRecord> all = getScans();
        int selectedIndex = integerParameter(request, "scan", Math.max(0, all.size() - 1));
        if (selectedIndex >= all.size()) {
            selectedIndex = Math.max(0, all.size() - 1);
        }
        ScanRecord selected = all.isEmpty() ? null : all.get(selectedIndex);
        String severity = boundedParameter(request, "severity", 24).toUpperCase(Locale.ROOT);
        if (!severity.isEmpty() && !SEVERITIES.contains(severity)) {
            severity = "";
        }
        String query = boundedParameter(request, "q", 120).strip();
        int page = integerParameter(request, "page", 1);
        return new DashboardPage(all, selectedIndex, selected, severity, query, page, omittedScanCount);
    }

    // Read-only export of bounded persisted report data; checkRead enforces Item.READ before serialization.
    @SuppressWarnings("lgtm[jenkins/csrf]")
    public void doJson(StaplerRequest2 request, StaplerResponse2 response) throws IOException {
        checkRead();
        response.setContentType("application/json; charset=UTF-8");
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader(
                "Content-Disposition",
                "attachment; filename=cloudattack-security-build-" + safeBuildNumber() + ".json");
        response.getWriter().write(toJson());
    }

    // Read-only export of bounded persisted report data; checkRead enforces Item.READ before serialization.
    @SuppressWarnings("lgtm[jenkins/csrf]")
    public void doSarif(StaplerRequest2 request, StaplerResponse2 response) throws IOException {
        checkRead();
        response.setContentType("application/sarif+json; charset=UTF-8");
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader(
                "Content-Disposition",
                "attachment; filename=cloudattack-security-build-" + safeBuildNumber() + ".sarif");
        response.getWriter().write(toSarif());
    }

    private synchronized String toJson() {
        JSONObject root = new JSONObject();
        root.put("schema", JSON_SCHEMA);
        root.put("build_number", run == null ? 0 : run.getNumber());
        root.put("omitted_scan_count", omittedScanCount);
        JSONArray records = new JSONArray();
        for (ScanRecord scan : getScans()) {
            JSONObject item = new JSONObject();
            item.put("execution_status", scan.status);
            item.put("started_at", scan.startedAt);
            item.put("finished_at", scan.finishedAt);
            item.put("input_type", scan.inputType);
            item.put("policy", scan.policyName);
            item.put("engine_version", scan.engineVersion);
            item.put("analysis_status", scan.analysisStatus);
            item.put("gate_mode", scan.gateMode);
            item.put("minimum_severity", scan.minimumSeverity);
            item.put("gate_decision", scan.gateDecision);
            item.put("diagnostic_code", scan.diagnosticCode);
            item.put("finding_count", scan.findingCount);
            item.put("omitted_finding_count", scan.omittedFindingCount);
            JSONObject counts = new JSONObject();
            counts.put("critical", scan.criticalCount);
            counts.put("high", scan.highCount);
            counts.put("medium", scan.mediumCount);
            counts.put("low", scan.lowCount);
            item.put("severity_counts", counts);
            JSONArray findings = new JSONArray();
            for (FindingRecord finding : scan.findings) {
                JSONObject f = new JSONObject();
                f.put("rule_id", finding.ruleId);
                f.put("stable_finding_id", finding.stableFindingId);
                f.put("severity", finding.severity);
                f.put("title", finding.title);
                f.put("change_classification", finding.changeClassification);
                f.put("risk_impact", finding.riskImpact);
                f.put("gate_outcome", finding.gateOutcome);
                f.put("remediation", finding.remediation);
                findings.add(f);
            }
            item.put("findings", findings);
            records.add(item);
        }
        root.put("scans", records);
        return root.toString(2);
    }

    private synchronized String toSarif() {
        JSONObject root = new JSONObject();
        root.put("$schema", SARIF_SCHEMA);
        root.put("version", "2.1.0");
        JSONArray runs = new JSONArray();
        for (ScanRecord scan : getScans()) {
            JSONObject sarifRun = new JSONObject();
            JSONObject tool = new JSONObject();
            JSONObject driver = new JSONObject();
            driver.put("name", "CloudAttack Community");
            if (!scan.engineVersion.isEmpty()) {
                driver.put("version", scan.engineVersion);
            }
            JSONArray rules = new JSONArray();
            JSONArray results = new JSONArray();
            for (FindingRecord finding : scan.findings) {
                String level = sarifLevel(finding.severity);
                JSONObject result = new JSONObject();
                if (!finding.ruleId.isEmpty()) {
                    result.put("ruleId", finding.ruleId);
                }
                result.put("level", level);
                JSONObject message = new JSONObject();
                message.put("text", finding.title);
                result.put("message", message);
                JSONObject properties = new JSONObject();
                properties.put("cloudattackSeverity", finding.severity);
                if (!finding.stableFindingId.isEmpty()) {
                    properties.put("cloudattackFindingId", finding.stableFindingId);
                    result.put(
                            "partialFingerprints",
                            JSONObject.fromObject(java.util.Map.of("cloudattack/finding-v1", finding.stableFindingId)));
                }
                if (!finding.changeClassification.isEmpty()) {
                    properties.put("cloudattackChangeClassification", finding.changeClassification);
                }
                if (!finding.riskImpact.isEmpty()) {
                    properties.put("cloudattackRiskImpact", finding.riskImpact);
                }
                if (!finding.gateOutcome.isEmpty()) {
                    properties.put("cloudattackGateOutcome", finding.gateOutcome);
                }
                if (!finding.remediation.isEmpty()) {
                    properties.put("cloudattackRemediation", finding.remediation);
                }
                result.put("properties", properties);
                results.add(result);

                if (!finding.ruleId.isEmpty() && !containsRule(rules, finding.ruleId)) {
                    JSONObject rule = new JSONObject();
                    rule.put("id", finding.ruleId);
                    rule.put("name", finding.title);
                    JSONObject description = new JSONObject();
                    description.put("text", finding.title);
                    rule.put("shortDescription", description);
                    JSONObject config = new JSONObject();
                    config.put("level", level);
                    rule.put("defaultConfiguration", config);
                    rules.add(rule);
                }
            }
            driver.put("rules", rules);
            tool.put("driver", driver);
            sarifRun.put("tool", tool);
            sarifRun.put("results", results);
            JSONObject properties = new JSONObject();
            properties.put("cloudattackExecutionStatus", scan.status);
            properties.put("cloudattackAnalysisStatus", scan.analysisStatus);
            properties.put("cloudattackGateDecision", scan.gateDecision);
            properties.put("cloudattackGateMode", scan.gateMode);
            properties.put("cloudattackPolicy", scan.policyName);
            properties.put("cloudattackMinimumSeverity", scan.minimumSeverity);
            if (!scan.diagnosticCode.isEmpty()) {
                properties.put("cloudattackDiagnosticCode", scan.diagnosticCode);
            }
            sarifRun.put("properties", properties);
            runs.add(sarifRun);
        }
        root.put("runs", runs);
        return root.toString(2);
    }

    private static boolean containsRule(JSONArray rules, String id) {
        for (Object entry : rules) {
            if (entry instanceof JSONObject rule && id.equals(rule.optString("id"))) {
                return true;
            }
        }
        return false;
    }

    private static String sarifLevel(String severity) {
        return switch (severity) {
            case "CRITICAL", "HIGH" -> "error";
            case "MEDIUM" -> "warning";
            case "LOW" -> "note";
            default -> "none";
        };
    }

    private String safeBuildNumber() {
        return run == null ? "0" : Integer.toString(Math.max(0, run.getNumber()));
    }

    private void checkRead() {
        if (run == null) {
            throw new IllegalStateException("CloudAttack build action is not attached to a run");
        }
        run.checkPermission(Item.READ);
    }

    private synchronized void save() throws IOException {
        if (run != null) {
            run.save();
        }
    }

    private static String boundedParameter(StaplerRequest2 request, String name, int max) {
        if (request == null) {
            return "";
        }
        String value = request.getParameter(name);
        return value == null ? "" : value.substring(0, Math.min(value.length(), max));
    }

    private static int integerParameter(StaplerRequest2 request, String name, int fallback) {
        try {
            return Math.max(0, Integer.parseInt(boundedParameter(request, name, 12)));
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static String safeDisplayText(String value, int maximumLength) {
        if (value == null) {
            return "";
        }
        String clean = value.replaceAll("[\\p{Cc}&&[^\\n\\t]]", " ")
                .replace('\r', ' ')
                .replaceAll("\\s+", " ")
                .strip();
        clean = URL_CREDENTIAL.matcher(clean).replaceAll("$1[REDACTED]$2");
        clean = SECRET_ASSIGNMENT.matcher(clean).replaceAll("$1=[REDACTED]");
        clean = COMMON_TOKEN.matcher(clean).replaceAll("[REDACTED]");
        clean = ACCESS_KEY.matcher(clean).replaceAll("[REDACTED]");
        clean = AWS_ARN.matcher(clean).replaceAll("[REDACTED]");
        clean = AWS_ACCOUNT.matcher(clean).replaceAll("[REDACTED]");
        if (clean.length() > maximumLength) {
            clean = clean.substring(0, maximumLength);
        }
        return clean;
    }

    private static String safeIdentifier(String value) {
        if (value == null || value.isBlank()) {
            return "";
        }
        String trimmed = safeDisplayText(value.trim(), 128);
        return DISPLAY_ID.matcher(trimmed).matches() ? trimmed : "";
    }

    private static String enumValue(String value, Set<String> allowed) {
        if (value == null || value.isBlank()) {
            return "";
        }
        String normalized = value.trim().toLowerCase(Locale.ROOT);
        return allowed.contains(normalized) ? normalized : "";
    }

    /** Starts a build record before any validation or scanner process can fail. */
    static ScanHandle begin(Run<?, ?> run, String policyName, String inputType) throws IOException {
        CloudAttackRunAction action;
        synchronized (run) {
            action = run.getAction(CloudAttackRunAction.class);
            if (action == null) {
                action = new CloudAttackRunAction();
                run.addAction(action);
                action.onAttached(run);
            }
        }
        return action.beginScan(policyName, inputType);
    }

    private synchronized ScanHandle beginScan(String policyName, String inputType) throws IOException {
        if (scans == null) {
            scans = new ArrayList<>();
        }
        if (scans.size() >= MAX_SCANS_PER_BUILD) {
            omittedScanCount++;
            save();
            return new ScanHandle(this, -1);
        }
        ScanRecord record = new ScanRecord();
        record.index = scans.size();
        record.status = "RUNNING";
        record.startedAt = System.currentTimeMillis();
        record.policyName = safeDisplayText(policyName, 100);
        record.inputType = "IAM_JSON".equals(inputType) || "TERRAFORM_PLAN_JSON".equals(inputType) ? inputType : "";
        scans.add(record);
        save();
        return new ScanHandle(this, record.index);
    }

    private synchronized void updatePolicy(int index, String policyName, String gateMode, String minimumSeverity)
            throws IOException {
        ScanRecord scan = find(index);
        if (scan == null) {
            return;
        }
        scan.policyName = safeDisplayText(policyName, 100);
        scan.gateMode = allowedGateMode(gateMode);
        scan.minimumSeverity = allowedSeverity(minimumSeverity);
        save();
    }

    private synchronized void finish(int index, String status, String diagnosticCode, EngineScanReport report)
            throws IOException {
        ScanRecord scan = find(index);
        if (scan == null) {
            return;
        }
        scan.status = allowedStatus(status);
        scan.diagnosticCode = safeDiagnostic(diagnosticCode);
        scan.finishedAt = System.currentTimeMillis();
        if (report != null) {
            scan.engineVersion = safeDisplayText(report.engineVersion(), 40);
            scan.analysisStatus =
                    "complete".equals(report.analysisStatus()) || "incomplete".equals(report.analysisStatus())
                            ? report.analysisStatus()
                            : "";
            scan.gateMode = allowedGateMode(report.gateMode());
            scan.minimumSeverity = allowedSeverity(report.minimumSeverity());
            scan.gateDecision = "passed".equals(report.gateDecision()) || "blocked".equals(report.gateDecision())
                    ? report.gateDecision()
                    : "";
            scan.findingCount = report.findingCount();
            scan.criticalCount = report.criticalCount();
            scan.highCount = report.highCount();
            scan.mediumCount = report.mediumCount();
            scan.lowCount = report.lowCount();
            scan.omittedFindingCount = report.omittedFindingCount();
            scan.findings.clear();
            for (EngineScanReport.Finding finding : report.findings()) {
                scan.findings.add(new FindingRecord(
                        safeIdentifier(finding.ruleId()),
                        safeIdentifier(finding.stableFindingId()),
                        SEVERITIES.contains(finding.severity()) ? finding.severity() : "OTHER",
                        safeDisplayText(finding.title(), 256),
                        enumValue(finding.changeClassification(), CHANGE_CLASSIFICATIONS),
                        enumValue(finding.riskImpact(), RISK_IMPACTS),
                        enumValue(finding.gateOutcome(), GATE_OUTCOMES),
                        safeDisplayText(finding.remediation(), 512)));
            }
        }
        save();
    }

    private ScanRecord find(int index) {
        if (index < 0 || scans == null || index >= scans.size()) {
            return null;
        }
        return scans.get(index);
    }

    private synchronized String status(int index) {
        ScanRecord scan = find(index);
        return scan == null ? null : scan.status;
    }

    private static String safeDiagnostic(String value) {
        if (value == null || !value.matches("[a-z0-9-]{1,80}")) {
            return "";
        }
        return value;
    }

    private static String allowedGateMode(String value) {
        return switch (value == null ? "" : value) {
            case "report-only", "new-or-changed", "all" -> value;
            default -> "";
        };
    }

    private static String allowedSeverity(String value) {
        if (value == null) {
            return "";
        }
        String upper = value.toUpperCase(Locale.ROOT);
        return Set.of("CRITICAL", "HIGH", "MEDIUM", "LOW").contains(upper) ? upper : "";
    }

    private static String allowedStatus(String value) {
        return switch (value == null ? "" : value) {
            case "RUNNING", "COMPLETE", "GATE_BLOCKED", "INCOMPLETE", "ERROR", "TIMED_OUT", "NOT_RUN" -> value;
            default -> "ERROR";
        };
    }

    public static final class ScanHandle {
        private final CloudAttackRunAction action;
        private final int index;

        private ScanHandle(CloudAttackRunAction action, int index) {
            this.action = action;
            this.index = index;
        }

        public boolean isRecorded() {
            return index >= 0;
        }

        public String getStatus() {
            return action.status(index);
        }

        void policy(String name, String gateMode, String minimumSeverity) throws IOException {
            action.updatePolicy(index, name, gateMode, minimumSeverity);
        }

        void finish(String status, String diagnosticCode, EngineScanReport report) throws IOException {
            action.finish(index, status, diagnosticCode, report);
        }
    }

    public static final class ScanRecord implements Serializable {
        @Serial
        private static final long serialVersionUID = 1L;

        private int index;
        private String status = "NOT_RUN";
        private long startedAt;
        private long finishedAt;
        private String inputType = "";
        private String policyName = "";
        private String engineVersion = "";
        private String analysisStatus = "";
        private String gateMode = "";
        private String minimumSeverity = "";
        private String gateDecision = "";
        private String diagnosticCode = "";
        private int findingCount;
        private int criticalCount;
        private int highCount;
        private int mediumCount;
        private int lowCount;
        private int omittedFindingCount;
        private List<FindingRecord> findings = new ArrayList<>();

        public int getIndex() {
            return index;
        }

        public String getStatus() {
            return status;
        }

        public String getStatusLabel() {
            return switch (status) {
                case "RUNNING" -> "Scan in progress";
                case "COMPLETE" -> "Analysis complete";
                case "GATE_BLOCKED" -> "Security gate blocked";
                case "INCOMPLETE" -> "Analysis incomplete";
                case "TIMED_OUT" -> "Scanner timed out";
                case "NOT_RUN" -> "Scan not performed";
                default -> "Scanner or configuration error";
            };
        }

        public String getStartedAt() {
            return formatTime(startedAt);
        }

        public String getFinishedAt() {
            return formatTime(finishedAt);
        }

        public String getInputType() {
            return inputType;
        }

        public String getPolicyName() {
            return policyName;
        }

        public String getEngineVersion() {
            return engineVersion;
        }

        public String getAnalysisStatus() {
            return analysisStatus;
        }

        public String getGateMode() {
            return gateMode;
        }

        public String getMinimumSeverity() {
            return minimumSeverity;
        }

        public String getGateDecision() {
            return gateDecision;
        }

        public String getDiagnosticCode() {
            return diagnosticCode;
        }

        public int getFindingCount() {
            return findingCount;
        }

        public int getCriticalCount() {
            return criticalCount;
        }

        public int getHighCount() {
            return highCount;
        }

        public int getMediumCount() {
            return mediumCount;
        }

        public int getLowCount() {
            return lowCount;
        }

        public int getOmittedFindingCount() {
            return omittedFindingCount;
        }

        public List<FindingRecord> getFindings() {
            return findings == null ? List.of() : List.copyOf(findings);
        }

        public boolean isCompleteAssessment() {
            return ("COMPLETE".equals(status) || "GATE_BLOCKED".equals(status)) && "complete".equals(analysisStatus);
        }

        public int getBlockingCount() {
            return countGate("blocked");
        }

        public int getExceptedCount() {
            return countGate("excepted");
        }

        public int getExistingCount() {
            return countChange("unchanged");
        }

        public int getNewCount() {
            return countChange("introduced");
        }

        public int getChangedCount() {
            return countChange("changed");
        }

        public String getSeverityLabel() {
            return "Critical: " + criticalCount + ", High: " + highCount + ", Medium: " + mediumCount + ", Low: "
                    + lowCount;
        }

        private int countGate(String value) {
            return findings == null
                    ? 0
                    : (int) findings.stream()
                            .filter(f -> value.equals(f.gateOutcome))
                            .count();
        }

        private int countChange(String value) {
            return findings == null
                    ? 0
                    : (int) findings.stream()
                            .filter(f -> value.equals(f.changeClassification))
                            .count();
        }

        private static String formatTime(long value) {
            return value <= 0 ? "" : Instant.ofEpochMilli(value).toString();
        }
    }

    public static final class FindingRecord implements Serializable {
        @Serial
        private static final long serialVersionUID = 1L;

        private final String ruleId;
        private final String stableFindingId;
        private final String severity;
        private final String title;
        private final String changeClassification;
        private final String riskImpact;
        private final String gateOutcome;
        private final String remediation;

        private FindingRecord(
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

        public String getRuleId() {
            return ruleId;
        }

        public String getStableFindingId() {
            return stableFindingId;
        }

        public String getSeverity() {
            return severity;
        }

        public String getTitle() {
            return title;
        }

        public String getChangeClassification() {
            return changeClassification;
        }

        public String getRiskImpact() {
            return riskImpact;
        }

        public String getGateOutcome() {
            return gateOutcome;
        }

        public String getRemediation() {
            return remediation;
        }
    }

    public static final class DashboardPage {
        private final List<ScanRecord> scans;
        private final int selectedIndex;
        private final ScanRecord selected;
        private final String severity;
        private final String query;
        private final int page;
        private final int omittedScanCount;
        private final List<FindingRecord> pageFindings;
        private final int totalPages;

        private DashboardPage(
                List<ScanRecord> scans,
                int selectedIndex,
                ScanRecord selected,
                String severity,
                String query,
                int requestedPage,
                int omittedScanCount) {
            this.scans = scans;
            this.selectedIndex = selectedIndex;
            this.selected = selected;
            this.severity = severity;
            this.query = query;
            this.omittedScanCount = omittedScanCount;
            List<FindingRecord> matching = selected == null
                    ? List.of()
                    : selected.getFindings().stream()
                            .filter(f -> severity.isEmpty() || severity.equals(f.severity))
                            .filter(f -> query.isEmpty()
                                    || (f.title + " " + f.ruleId + " " + f.stableFindingId + " " + f.remediation)
                                            .toLowerCase(Locale.ROOT)
                                            .contains(query.toLowerCase(Locale.ROOT)))
                            .toList();
            totalPages = Math.max(1, (matching.size() + PAGE_SIZE - 1) / PAGE_SIZE);
            page = Math.max(1, Math.min(requestedPage, totalPages));
            int start = (page - 1) * PAGE_SIZE;
            pageFindings =
                    matching.subList(Math.min(start, matching.size()), Math.min(start + PAGE_SIZE, matching.size()));
        }

        public List<ScanRecord> getScans() {
            return scans;
        }

        public int getSelectedIndex() {
            return selectedIndex;
        }

        public ScanRecord getSelected() {
            return selected;
        }

        public String getSeverity() {
            return severity;
        }

        public String getQuery() {
            return query;
        }

        public int getPage() {
            return page;
        }

        public int getTotalPages() {
            return totalPages;
        }

        public List<FindingRecord> getPageFindings() {
            return pageFindings;
        }

        public int getOmittedScanCount() {
            return omittedScanCount;
        }

        public String getPreviousUrl() {
            return page <= 1 ? "" : pageUrl(page - 1);
        }

        public String getNextUrl() {
            return page >= totalPages ? "" : pageUrl(page + 1);
        }

        public String getJsonUrl() {
            return endpointUrl("json");
        }

        public String getSarifUrl() {
            return endpointUrl("sarif");
        }

        private String pageUrl(int targetPage) {
            StringBuilder url = new StringBuilder(endpointUrl(""));
            url.append("?scan=").append(selectedIndex).append("&page=").append(targetPage);
            if (!severity.isEmpty()) {
                url.append("&severity=").append(enc(severity));
            }
            if (!query.isEmpty()) {
                url.append("&q=").append(enc(query));
            }
            return url.toString();
        }

        private static String endpointUrl(String endpoint) {
            StaplerRequest2 request = Stapler.getCurrentRequest2();
            String base = request == null ? "" : request.getRequestURI().split("\\?", 2)[0];
            if (endpoint.isEmpty()) {
                return base;
            }
            return base.endsWith("/") ? base + endpoint : base + "/" + endpoint;
        }

        private static String enc(String value) {
            return URLEncoder.encode(value, StandardCharsets.UTF_8);
        }
    }
}
