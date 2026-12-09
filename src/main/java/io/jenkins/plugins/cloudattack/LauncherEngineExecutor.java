package io.jenkins.plugins.cloudattack;

import hudson.FilePath;
import hudson.Launcher;
import hudson.Proc;
import hudson.model.Computer;
import hudson.model.Executor;
import hudson.model.Node;
import hudson.model.Run;
import hudson.model.TaskListener;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import jenkins.model.Jenkins;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import net.sf.json.JSONSerializer;

/** Executes the reviewed CLI through the build's Jenkins Launcher on its assigned agent. */
public final class LauncherEngineExecutor implements EngineExecutor {
    private static final int MAX_VERSION_OUTPUT_BYTES = 4096;
    private static final int MAX_ENGINE_DIAGNOSTIC_BYTES = 8192;
    private static final int MAX_VALIDATED_FINDINGS = 5000;
    private static final int MAX_REPORT_NESTING_DEPTH = 64;
    private static final int MAX_STORED_FINDINGS = CloudAttackRunAction.MAX_FINDINGS_PER_SCAN;
    private static final Pattern SAFE_REPORT_ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}");
    private static final Pattern VERSION_OUTPUT =
            Pattern.compile("cloudattack version ([^ ]+) \\(revision ([^,\\r\\n]+), built ([^)\\r\\n]+)\\)\\s*");
    private static final OutputStream DISCARD = new OutputStream() {
        @Override
        public void write(int b) {}

        @Override
        public void write(byte[] b, int off, int len) {}
    };

    @Override
    public EngineExecutionResult execute(
            EngineInstallation installation,
            EngineCommand command,
            Run<?, ?> run,
            FilePath workspace,
            Launcher launcher,
            Duration timeout,
            int maximumOutputBytes,
            TaskListener listener)
            throws IOException, InterruptedException {
        if (installation == null
                || command == null
                || run == null
                || workspace == null
                || launcher == null
                || timeout == null) {
            return error(-1);
        }
        if (maximumOutputBytes < 1 || maximumOutputBytes > MAX_VERSION_OUTPUT_BYTES) {
            return error(-1);
        }
        if (!isAssignedAgent(run) || launcher.getChannel() == null) {
            return error(-1);
        }

        long deadline = System.nanoTime() + timeout.toNanos();
        FilePath policyConfig = null;
        String phase = "input-validation";
        try {
            AgentFiles.validateInput(workspace, command.input().value());
            phase = "executable-verification";
            AgentFiles.ExecutableInfo executable = AgentFiles.inspectExecutable(workspace, installation.executable());
            if (!installation.expectedSha256().equalsIgnoreCase(executable.sha256())) {
                return error(-1, "executable-identity-mismatch");
            }
            EnginePolicy policy = command.policy();
            String baselinePath = null;
            if (policy.baselineFile() != null) {
                phase = "baseline-validation";
                baselinePath = AgentFiles.inspectPolicyFile(
                                workspace, policy.policyDirectory(), policy.baselineFile(), policy.baselineSha256())
                        .canonicalPath();
            }
            String exceptionsPath = null;
            if (policy.exceptionsFile() != null) {
                phase = "exception-validation";
                exceptionsPath = AgentFiles.inspectPolicyFile(
                                workspace, policy.policyDirectory(), policy.exceptionsFile(), policy.exceptionsSha256())
                        .canonicalPath();
            }

            phase = "engine-version-check";
            LimitedCapture versionOutput = new LimitedCapture(maximumOutputBytes);
            int versionExit = launchAndWait(
                    launcher,
                    workspace,
                    List.of(executable.canonicalPath(), "version"),
                    versionOutput,
                    DISCARD,
                    remainingMillis(deadline));
            if (versionExit == Integer.MIN_VALUE) {
                return new EngineExecutionResult(EngineExecutionResult.Status.TIMED_OUT, -1, versionOutput.truncated());
            }
            if (versionExit != 0
                    || versionOutput.truncated()
                    || !matchesExpectedVersion(versionOutput.asUtf8(), installation.expectedVersion())) {
                return new EngineExecutionResult(
                        EngineExecutionResult.Status.EXECUTION_ERROR,
                        versionExit,
                        versionOutput.truncated(),
                        "engine-version-check-failed");
            }

            // Explicit config prevents a workspace .cloudattack.yml from affecting this scan.
            phase = "policy-config-staging";
            policyConfig = workspace.createTextTempFile("cloudattack-policy-", ".yml", "version: 1\n", false);
            List<String> commandLine = new ArrayList<>();
            commandLine.add(executable.canonicalPath());
            commandLine.addAll(command.arguments(policyConfig.getRemote(), baselinePath, exceptionsPath));
            LimitedCapture reportOutput = new LimitedCapture(AgentFiles.MAX_REPORT_BYTES);
            LimitedCapture engineDiagnostic = new LimitedCapture(MAX_ENGINE_DIAGNOSTIC_BYTES);
            phase = "engine-scan-launch";
            int scanExit = launchAndWait(
                    launcher, workspace, commandLine, reportOutput, engineDiagnostic, remainingMillis(deadline));
            if (scanExit == Integer.MIN_VALUE) {
                return new EngineExecutionResult(EngineExecutionResult.Status.TIMED_OUT, -1, false);
            }
            if (reportOutput.truncated()) {
                return new EngineExecutionResult(EngineExecutionResult.Status.EXECUTION_ERROR, scanExit, true);
            }
            if (scanExit == 2) {
                return new EngineExecutionResult(
                        EngineExecutionResult.Status.EXECUTION_ERROR,
                        scanExit,
                        false,
                        EngineDiagnostic.classify(engineDiagnostic.asUtf8()));
            }
            if (scanExit != 0 && scanExit != 1) {
                return error(scanExit, "engine-exit-unsupported");
            }

            phase = "engine-report-validation";
            EngineScanReport report = parseReport(reportOutput.bytes(), installation, command);
            if (report == null) {
                return error(scanExit, "engine-report-invalid");
            }
            if ("incomplete".equals(report.analysisStatus())
                    && policy.incompleteAnalysis() == EnginePolicy.IncompleteAnalysis.BLOCK) {
                return new EngineExecutionResult(
                        EngineExecutionResult.Status.INCOMPLETE_ANALYSIS,
                        scanExit,
                        false,
                        report.findingCount(),
                        report.engineVersion(),
                        report.analysisStatus(),
                        report.gateMode(),
                        report.gateDecision(),
                        report);
            }
            if (scanExit == 1 && "blocked".equals(report.gateDecision())) {
                return new EngineExecutionResult(
                        EngineExecutionResult.Status.GATE_BLOCKED,
                        scanExit,
                        false,
                        report.findingCount(),
                        report.engineVersion(),
                        report.analysisStatus(),
                        report.gateMode(),
                        report.gateDecision(),
                        report);
            }
            if (scanExit == 0 && "passed".equals(report.gateDecision())) {
                return new EngineExecutionResult(
                        EngineExecutionResult.Status.COMPLETED,
                        scanExit,
                        false,
                        report.findingCount(),
                        report.engineVersion(),
                        report.analysisStatus(),
                        report.gateMode(),
                        report.gateDecision(),
                        report);
            }
            return error(scanExit);
        } catch (IOException e) {
            return error(-1, phaseDiagnostic(phase));
        } finally {
            if (policyConfig != null) {
                try {
                    if (!policyConfig.delete()) {
                        listener.getLogger().println("CloudAttack temporary policy config cleanup failed.");
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw e;
                } catch (IOException e) {
                    listener.getLogger().println("CloudAttack temporary policy config cleanup failed.");
                }
            }
        }
    }

    private static boolean isAssignedAgent(Run<?, ?> run) {
        Executor executor = run.getExecutor();
        if (executor == null) {
            return false;
        }
        Computer computer = executor.getOwner();
        if (computer == null || computer == Jenkins.get().toComputer()) {
            return false;
        }
        Node node = computer.getNode();
        return node != null && node != Jenkins.get();
    }

    private static EngineExecutionResult error(int exitCode) {
        return new EngineExecutionResult(EngineExecutionResult.Status.EXECUTION_ERROR, exitCode, false);
    }

    private static EngineExecutionResult error(int exitCode, String diagnosticCode) {
        return new EngineExecutionResult(EngineExecutionResult.Status.EXECUTION_ERROR, exitCode, false, diagnosticCode);
    }

    private static String phaseDiagnostic(String phase) {
        return switch (phase) {
            case "input-validation" -> "agent-input-validation-failed";
            case "executable-verification" -> "trusted-executable-verification-failed";
            case "baseline-validation" -> "trusted-baseline-validation-failed";
            case "exception-validation" -> "trusted-exception-validation-failed";
            case "engine-version-check" -> "engine-version-check-failed";
            case "policy-config-staging" -> "policy-config-staging-failed";
            case "engine-scan-launch" -> "engine-launch-failed";
            case "engine-report-validation" -> "engine-report-invalid";
            default -> "agent-execution-failed";
        };
    }

    private static long remainingMillis(long deadline) {
        long remaining = deadline - System.nanoTime();
        if (remaining <= 0) {
            return 0;
        }
        return Math.max(1, TimeUnit.NANOSECONDS.toMillis(remaining));
    }

    private static int launchAndWait(
            Launcher launcher,
            FilePath workspace,
            List<String> args,
            OutputStream stdout,
            OutputStream stderr,
            long timeoutMillis)
            throws IOException, InterruptedException {
        if (timeoutMillis <= 0) {
            return Integer.MIN_VALUE;
        }
        Proc process = null;
        try {
            process = launcher.launch()
                    .cmds(args)
                    .pwd(workspace)
                    .stdout(stdout)
                    .stderr(stderr)
                    .quiet(true)
                    .start();
            long started = System.nanoTime();
            int exitCode = process.joinWithTimeout(timeoutMillis, TimeUnit.MILLISECONDS, TaskListener.NULL);
            if (System.nanoTime() - started >= TimeUnit.MILLISECONDS.toNanos(timeoutMillis)) {
                return Integer.MIN_VALUE;
            }
            return exitCode;
        } catch (InterruptedException e) {
            cancelProcess(process, e);
            throw e;
        } catch (IOException | RuntimeException e) {
            InterruptedException interruption = asInterruption(e);
            if (interruption == null) {
                throw e;
            }
            cancelProcess(process, interruption);
            throw interruption;
        }
    }

    private static void cancelProcess(Proc process, InterruptedException interruption) {
        if (process != null) {
            try {
                process.kill();
            } catch (IOException | InterruptedException killFailure) {
                interruption.addSuppressed(killFailure);
            }
        }
        Thread.currentThread().interrupt();
    }

    static InterruptedException asInterruption(Throwable failure) {
        Throwable current = failure;
        for (int depth = 0; current != null && depth < 32; depth++, current = current.getCause()) {
            if (current instanceof InterruptedException) {
                if (current == failure) {
                    return (InterruptedException) current;
                }
                InterruptedException interruption =
                        new InterruptedException("Remote CloudAttack process operation was interrupted.");
                interruption.initCause(failure);
                return interruption;
            }
        }
        return null;
    }

    private static boolean matchesExpectedVersion(String text, String expectedVersion) {
        Matcher matcher = VERSION_OUTPUT.matcher(text.trim());
        return matcher.matches()
                && expectedVersion.equals(matcher.group(1))
                && !matcher.group(2).isBlank()
                && !matcher.group(3).isBlank();
    }

    private static EngineScanReport parseReport(byte[] bytes, EngineInstallation installation, EngineCommand command) {
        if (bytes == null || bytes.length == 0 || bytes.length > AgentFiles.MAX_REPORT_BYTES) {
            return null;
        }
        try {
            if (!hasSafeJsonNesting(bytes)) {
                return null;
            }
            String json = decodeUtf8(bytes);
            if (json == null) {
                return null;
            }
            Object parsed = JSONSerializer.toJSON(json);
            if (!(parsed instanceof JSONObject report)) {
                return null;
            }
            JSONObject tool = report.optJSONObject("tool");
            JSONObject scan = report.optJSONObject("scan");
            JSONObject analysis = report.optJSONObject("analysis");
            JSONObject gate = report.optJSONObject("gate");
            JSONObject summary = report.optJSONObject("summary");
            JSONObject privacy = report.optJSONObject("privacy");
            JSONObject compatibility = report.optJSONObject("compatibility");
            JSONArray findings = report.optJSONArray("findings");
            if (!"1.2".equals(report.optString("schema_version"))
                    || tool == null
                    || !"cloudattack".equals(tool.optString("name"))
                    || !"community".equals(tool.optString("edition"))
                    || !installation.expectedVersion().equals(tool.optString("version"))
                    || scan == null
                    || !command.inputType().reportSourceType().equals(scan.optString("source_type"))
                    || analysis == null
                    || gate == null
                    || summary == null
                    || privacy == null
                    || compatibility == null
                    || findings == null
                    || !privacy.optBoolean("sensitive_values_redacted", false)
                    || !installation.expectedVersion().equals(compatibility.optString("engine_version"))
                    || !"1.2".equals(compatibility.optString("report_schema"))) {
                return null;
            }
            String analysisStatus = analysis.optString("status");
            String gateMode = gate.optString("mode");
            String minimumSeverity = gate.optString("minimum_severity").toUpperCase(Locale.ROOT);
            String incompletePolicy = gate.optString("incomplete_analysis").toLowerCase(Locale.ROOT);
            String gateDecision = gate.optString("decision");
            int findingCount = summary.optInt("total", -1);
            if ((!"complete".equals(analysisStatus) && !"incomplete".equals(analysisStatus))
                    || (!"report-only".equals(gateMode)
                            && !"new-or-changed".equals(gateMode)
                            && !"all".equals(gateMode))
                    || (!"passed".equals(gateDecision) && !"blocked".equals(gateDecision))
                    || !command.policy().mode().cliValue().equals(gateMode)
                    || !command.policy().minimumSeverity().name().equals(minimumSeverity)
                    || !command.policy().incompleteAnalysis().cliValue().equals(incompletePolicy)
                    || findingCount < 0
                    || findingCount > MAX_VALIDATED_FINDINGS
                    || findingCount != findings.size()) {
                return null;
            }
            int criticalCount = 0;
            int highCount = 0;
            int mediumCount = 0;
            int lowCount = 0;
            int blockedCount = 0;
            List<EngineScanReport.Finding> safeFindings = new ArrayList<>();
            for (int index = 0; index < findings.size(); index++) {
                Object item = findings.get(index);
                if (!(item instanceof JSONObject finding)) {
                    return null;
                }
                String severity = requiredString(finding, "severity");
                String title = requiredString(finding, "title");
                String ruleId = optionalString(finding, "rule_id");
                String identityStatus = optionalString(finding, "identity_status");
                String findingId = optionalString(finding, "finding_id");
                String changeClassification = optionalString(finding, "change_classification");
                String riskImpact = optionalString(finding, "risk_impact");
                String gateOutcome = optionalString(finding, "gate_outcome");
                String remediation = optionalString(finding, "remediation");
                if (severity == null
                        || title == null
                        || title.isBlank()
                        || title.length() > 8192
                        || ruleId == null
                        || (!ruleId.isEmpty() && !SAFE_REPORT_ID.matcher(ruleId).matches())
                        || identityStatus == null
                        || findingId == null
                        || changeClassification == null
                        || !isOptionalEnum(
                                changeClassification, "introduced", "changed", "resolved", "unchanged", "unknown")
                        || riskImpact == null
                        || !isOptionalEnum(
                                riskImpact,
                                "introduced",
                                "materially_worsened",
                                "reduced",
                                "unchanged",
                                "context_only",
                                "resolved",
                                "unknown")
                        || gateOutcome == null
                        || !isOptionalEnum(gateOutcome, "reported", "non_blocking", "excepted", "blocked")
                        || remediation == null
                        || remediation.length() > 8192) {
                    return null;
                }
                switch (severity) {
                    case "CRITICAL" -> criticalCount++;
                    case "HIGH" -> highCount++;
                    case "MEDIUM" -> mediumCount++;
                    case "LOW" -> lowCount++;
                    default -> {
                        return null;
                    }
                }
                if ("blocked".equals(gateOutcome)) {
                    blockedCount++;
                }
                if (index < MAX_STORED_FINDINGS) {
                    String stableFindingId = "stable".equals(identityStatus)
                                    && SAFE_REPORT_ID.matcher(findingId).matches()
                            ? findingId
                            : "";
                    safeFindings.add(new EngineScanReport.Finding(
                            ruleId,
                            stableFindingId,
                            severity,
                            title,
                            changeClassification,
                            riskImpact,
                            gateOutcome,
                            remediation));
                }
            }
            if (criticalCount != requiredInteger(summary, "critical")
                    || highCount != requiredInteger(summary, "high")
                    || mediumCount != requiredInteger(summary, "medium")
                    || lowCount != requiredInteger(summary, "low")
                    || blockedCount != requiredInteger(gate, "blocked_findings")
                    || (blockedCount > 0 && !"blocked".equals(gateDecision))) {
                return null;
            }
            return new EngineScanReport(
                    installation.expectedVersion(),
                    analysisStatus,
                    gateMode,
                    minimumSeverity,
                    gateDecision,
                    findingCount,
                    criticalCount,
                    highCount,
                    mediumCount,
                    lowCount,
                    safeFindings,
                    Math.max(0, findingCount - safeFindings.size()));
        } catch (RuntimeException e) {
            return null;
        }
    }

    static String decodeUtf8(byte[] bytes) {
        try {
            return StandardCharsets.UTF_8
                    .newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            return null;
        }
    }

    static boolean hasSafeJsonNesting(byte[] bytes) {
        int depth = 0;
        boolean inString = false;
        boolean escaped = false;
        for (byte value : bytes) {
            int character = value & 0xff;
            if (inString) {
                if (escaped) {
                    escaped = false;
                } else if (character == '\\') {
                    escaped = true;
                } else if (character == '"') {
                    inString = false;
                }
                continue;
            }
            if (character == '"') {
                inString = true;
            } else if (character == '{' || character == '[') {
                if (++depth > MAX_REPORT_NESTING_DEPTH) {
                    return false;
                }
            } else if (character == '}' || character == ']') {
                if (--depth < 0) {
                    return false;
                }
            }
        }
        return depth == 0 && !inString;
    }

    private static String requiredString(JSONObject object, String key) {
        Object value = object.get(key);
        return value instanceof String text ? text : null;
    }

    private static String optionalString(JSONObject object, String key) {
        if (!object.containsKey(key)) {
            return "";
        }
        return requiredString(object, key);
    }

    private static int requiredInteger(JSONObject object, String key) {
        Object value = object.get(key);
        if (!(value instanceof Number number)) {
            return -1;
        }
        double doubleValue = number.doubleValue();
        int intValue = number.intValue();
        return doubleValue == intValue ? intValue : -1;
    }

    private static boolean isOptionalEnum(String value, String... choices) {
        if (value.isEmpty()) {
            return true;
        }
        for (String choice : choices) {
            if (choice.equals(value)) {
                return true;
            }
        }
        return false;
    }

    private static final class LimitedCapture extends OutputStream {
        private final byte[] data;
        private int length;
        private boolean truncated;

        LimitedCapture(int maximumBytes) {
            data = new byte[maximumBytes];
        }

        @Override
        public synchronized void write(int value) {
            if (length == data.length) {
                truncated = true;
            } else {
                data[length++] = (byte) value;
            }
        }

        @Override
        public synchronized void write(byte[] source, int offset, int count) {
            int available = data.length - length;
            int copied = Math.min(available, count);
            if (copied > 0) {
                System.arraycopy(source, offset, data, length, copied);
                length += copied;
            }
            if (copied < count) {
                truncated = true;
            }
        }

        synchronized boolean truncated() {
            return truncated;
        }

        synchronized String asUtf8() {
            return new String(data, 0, length, StandardCharsets.UTF_8);
        }

        synchronized byte[] bytes() {
            return java.util.Arrays.copyOf(data, length);
        }
    }
}
