package io.jenkins.plugins.cloudattack;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import hudson.FilePath;
import hudson.model.FreeStyleBuild;
import hudson.model.FreeStyleProject;
import hudson.model.Result;
import hudson.remoting.VirtualChannel;
import hudson.slaves.DumbSlave;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.TimeUnit;
import jenkins.agents.ControllerToAgentFileCallable;
import jenkins.model.Jenkins;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

@WithJenkins
class LauncherEngineExecutorTest {
    @Test
    void assignedAgentExecutesIamAndTerraformInputsWithSanitizedOutput(JenkinsRule j) throws Exception {
        DumbSlave agent = createAgent(j);
        Fixture iamFixture = installFixture(j, agent, "1.1.0", "valid", 0, "complete", "report-only", "passed", 1, 120);

        FreeStyleBuild iam = runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", iamFixture, Result.SUCCESS);
        assertEquals(Result.SUCCESS, iam.getResult());
        j.assertLogContains("execution=completed engineVersion=1.1.0 analysis=complete findings=1", iam);
        j.assertLogContains(
                "policyMode=report-only minimumSeverity=HIGH incompletePolicy=block gateDecision=passed exitCode=0",
                iam);
        assertFalse(iam.getLog().contains("FIXTURE_RAW_"));

        Fixture planFixture =
                installFixture(j, agent, "1.1.0", "valid", 0, "complete", "report-only", "passed", 0, 120);
        FreeStyleBuild zeroFindings =
                runBuild(j, agent, TestInputType.TERRAFORM_PLAN_JSON, "plan.json", planFixture, Result.SUCCESS);
        assertEquals(Result.SUCCESS, zeroFindings.getResult());
        j.assertLogContains(
                "analysis=complete findings=0 policy=Built-in defaults policyMode=report-only minimumSeverity=HIGH",
                zeroFindings);
    }

    @Test
    void exitOneWithBlockedGateIsNotReportedAsSuccessfulExecution(JenkinsRule j) throws Exception {
        DumbSlave agent = createAgent(j);
        Fixture fixture = installFixture(j, agent, "1.1.0", "valid", 1, "complete", "all", "blocked", 1, 120);
        configurePolicy(j, agent, "all-policy", "all", "HIGH", "block", null, null, null, null);

        FreeStyleBuild build =
                runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", fixture, Result.FAILURE, "all-policy");

        assertEquals(Result.FAILURE, build.getResult());
        j.assertLogContains(
                "execution=completed analysis=complete findings=1 policy=all-policy policyMode=all minimumSeverity=HIGH gateDecision=blocked exitCode=1",
                build);
        assertFalse(build.getLog().contains("execution=completed engineVersion="));
    }

    @Test
    void administratorPolicyOverridesWorkspaceConfigAndCanReportIncompleteAnalysis(JenkinsRule j) throws Exception {
        DumbSlave agent = createAgent(j);
        Fixture fixture = installFixture(
                j, agent, "1.1.0", "valid", 0, "incomplete", "all", "passed", 1, 120, "CRITICAL", "report");
        configurePolicy(j, agent, "report-incomplete", "all", "CRITICAL", "report", null, null, null, null);
        FreeStyleProject job = createJob(j, agent, TestInputType.IAM_JSON, "iam.json", fixture, "report-incomplete");
        FilePath workspace = agent.getWorkspaceFor(job);
        workspace.child(".cloudattack.yml").write("version: 1\nmode: all\nminimum_severity: low\n", "UTF-8");

        FreeStyleBuild build = j.buildAndAssertStatus(Result.SUCCESS, job);

        assertEquals(Result.SUCCESS, build.getResult());
        j.assertLogContains(
                "policy=report-incomplete policyMode=all minimumSeverity=CRITICAL incompletePolicy=report", build);
        j.assertLogContains("analysis=incomplete findings=1", build);
        j.assertLogContains("selected administrator policy allows reporting it", build);
    }

    @Test
    void policySourcesAreAgentCheckedAndPinnedBySha256(JenkinsRule j) throws Exception {
        DumbSlave agent = createAgent(j);
        Fixture fixture = installFixture(j, agent, "1.1.0", "valid", 0, "complete", "report-only", "passed", 0, 120);
        FilePath directory = agent.getRootPath().child("cloudattack-policy-pinned-policy");
        directory.mkdirs();
        FilePath baseline = directory.child("baseline.json");
        baseline.write("{\"version\":1,\"entries\":[]}", "UTF-8");
        String baselineSha = sha256(baseline);
        assertEquals(
                baselineSha,
                AgentFiles.inspectPolicyFile(agent.getRootPath(), directory.getRemote(), "baseline.json", baselineSha)
                        .sha256());

        configurePolicy(
                j, agent, "pinned-policy", "report-only", "HIGH", "block", "baseline.json", baselineSha, null, null);
        FreeStyleBuild accepted =
                runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", fixture, Result.SUCCESS, "pinned-policy");
        assertEquals(Result.SUCCESS, accepted.getResult());

        configurePolicy(
                j, agent, "pinned-policy", "report-only", "HIGH", "block", "baseline.json", "0".repeat(64), null, null);
        FreeStyleBuild rejected =
                runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", fixture, Result.FAILURE, "pinned-policy");
        assertEquals(Result.FAILURE, rejected.getResult());
        j.assertLogContains("execution=error exitCode=-1", rejected);
    }

    @Test
    void scannerPolicyValidationErrorForExpiredExceptionFailsClosed(JenkinsRule j) throws Exception {
        // The synthetic CLI validates argument delivery, then models the engine's exit-2 policy rejection contract.
        DumbSlave agent = createAgent(j);
        Fixture fixture = installFixture(j, agent, "1.1.0", "error", 2, "complete", "report-only", "passed", 0, 120);
        FilePath directory = agent.getRootPath().child("cloudattack-policy-expired-exception");
        directory.mkdirs();
        FilePath exceptions = directory.child("exceptions.json");
        exceptions.write(
                "{\"version\":1,\"exceptions\":[{\"reason\":\"expired test exception\",\"expires_at\":\"2000-01-01T00:00:00Z\"}]}\n",
                "UTF-8");
        String exceptionsSha = sha256(exceptions);
        assertEquals(
                exceptionsSha,
                AgentFiles.inspectPolicyFile(
                                agent.getRootPath(), directory.getRemote(), "exceptions.json", exceptionsSha)
                        .sha256());
        configurePolicy(
                j,
                agent,
                "expired-exception",
                "report-only",
                "HIGH",
                "block",
                null,
                null,
                "exceptions.json",
                exceptionsSha);

        FreeStyleBuild build =
                runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", fixture, Result.FAILURE, "expired-exception");

        assertEquals(Result.FAILURE, build.getResult());
        j.assertLogContains("execution=error exitCode=2", build);
        assertFalse(build.getLog().contains("execution=completed"));
    }

    @Test
    void scannerErrorMalformedOutputAndUnexpectedExitFailClosed(JenkinsRule j) throws Exception {
        DumbSlave agent = createAgent(j);
        assertFailure(
                j, agent, "1.1.0", "error", 2, "complete", "report-only", "passed", 0, "execution=error exitCode=2");
        assertFailure(
                j,
                agent,
                "1.1.0",
                "unexpected",
                7,
                "complete",
                "report-only",
                "passed",
                0,
                "execution=error exitCode=7");
        assertFailure(
                j,
                agent,
                "1.1.0",
                "malformed",
                0,
                "complete",
                "report-only",
                "passed",
                0,
                "execution=error exitCode=0");
    }

    @Test
    void missingEngineChecksumAndVersionMismatchFailClosed(JenkinsRule j) throws Exception {
        DumbSlave agent = createAgent(j);

        FilePath missing = agent.getRootPath().child("missing-cloudattack-fixture");
        configureInstallation(j, "approved-v1", missing.getRemote(), "1.1.0", "a".repeat(64), 120);
        FreeStyleBuild missingBuild = runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", null, Result.FAILURE);
        assertEquals(Result.FAILURE, missingBuild.getResult());
        j.assertLogContains("execution=error exitCode=-1", missingBuild);

        Fixture checksumFixture =
                installFixture(j, agent, "1.1.0", "valid", 0, "complete", "report-only", "passed", 0, 120);
        configureInstallation(j, "approved-v1", checksumFixture.executable().getRemote(), "1.1.0", "b".repeat(64), 120);
        FreeStyleBuild checksumBuild =
                runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", checksumFixture, Result.FAILURE);
        assertEquals(Result.FAILURE, checksumBuild.getResult());
        j.assertLogContains("execution=error exitCode=-1", checksumBuild);

        Fixture versionFixture =
                installFixture(j, agent, "1.1.2", "valid", 0, "complete", "report-only", "passed", 0, 120);
        FreeStyleBuild versionBuild =
                runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", versionFixture, Result.FAILURE);
        assertEquals(Result.FAILURE, versionBuild.getResult());
        j.assertLogContains("execution=error exitCode=0", versionBuild);
        assertFalse(versionBuild.getLog().contains("execution=completed"));
    }

    @Test
    void incompleteAnalysisAndExcessiveReportFailClosed(JenkinsRule j) throws Exception {
        DumbSlave agent = createAgent(j);
        Fixture incompleteFixture =
                installFixture(j, agent, "1.1.0", "valid", 1, "incomplete", "report-only", "blocked", 1, 120);
        FreeStyleBuild incomplete =
                runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", incompleteFixture, Result.FAILURE);
        assertEquals(Result.FAILURE, incomplete.getResult());
        j.assertLogContains("execution=incomplete analysis=incomplete", incomplete);
        assertFalse(incomplete.getLog().contains("execution=completed engineVersion="));

        Fixture excessiveFixture =
                installFixture(j, agent, "1.1.0", "too-large", 0, "complete", "report-only", "passed", 0, 120);
        FreeStyleBuild excessive =
                runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", excessiveFixture, Result.FAILURE);
        assertEquals(Result.FAILURE, excessive.getResult());
        j.assertLogContains("execution=error exitCode=0", excessive);
    }

    @Test
    void agentRejectsMissingInputAndSymbolicLinkEscape(JenkinsRule j) throws Exception {
        DumbSlave agent = createAgent(j);
        FilePath workspace = agent.getRootPath().child("path-check-workspace");
        workspace.mkdirs();
        assertThrows(IOException.class, () -> AgentFiles.validateInput(workspace, "missing.json"));

        FilePath outside = agent.getRootPath().child("outside-input");
        outside.mkdirs();
        outside.child("outside-input.json").write("{}", "UTF-8");
        workspace.act(new CreateSymlinkCallable("escape", outside.getRemote()));
        try {
            assertTrue(workspace.child("escape").exists(), "the agent filesystem escape fixture was not created");
            assertThrows(IOException.class, () -> AgentFiles.validateInput(workspace, "escape/outside-input.json"));
        } finally {
            workspace.act(new DeleteLinkCallable("escape"));
        }
    }

    @Test
    void timeoutTerminatesTheAgentScannerProcess(JenkinsRule j) throws Exception {
        DumbSlave agent = createAgent(j);
        Fixture fixture = installFixture(j, agent, "1.1.0", "sleep-scan", 0, "complete", "report-only", "passed", 0, 1);

        FreeStyleBuild build = runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", fixture, Result.FAILURE);

        assertEquals(Result.FAILURE, build.getResult());
        j.assertLogContains("execution=timeout", build);
    }

    @Test
    void interruptionCancelsTheAgentProcess(JenkinsRule j) throws Exception {
        DumbSlave agent = createAgent(j);
        Fixture fixture =
                installFixture(j, agent, "1.1.0", "sleep-version", 0, "complete", "report-only", "passed", 0, 120);
        FreeStyleProject job = createJob(j, agent, TestInputType.IAM_JSON, "iam.json", fixture);
        FilePath workspace = agent.getWorkspaceFor(job);

        var future = job.scheduleBuild2(0);
        FreeStyleBuild build = future.waitForStart();
        FilePath marker = workspace.child(".cloudattack-version-started");
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (!marker.exists() && System.nanoTime() < deadline) {
            Thread.sleep(100);
        }
        assertTrue(marker.exists(), "fixture did not start its version process");
        build.getExecutor().interrupt();
        j.waitForCompletion(build);
        assertEquals(Result.ABORTED, build.getResult());
    }

    private static DumbSlave createAgent(JenkinsRule j) throws Exception {
        return j.createOnlineSlave();
    }

    private static FreeStyleBuild runBuild(
            JenkinsRule j,
            DumbSlave agent,
            TestInputType inputType,
            String inputPath,
            Fixture fixture,
            Result expectedStatus)
            throws Exception {
        return runBuild(j, agent, inputType, inputPath, fixture, expectedStatus, null);
    }

    private static FreeStyleBuild runBuild(
            JenkinsRule j,
            DumbSlave agent,
            TestInputType inputType,
            String inputPath,
            Fixture fixture,
            Result expectedStatus,
            String policyName)
            throws Exception {
        return j.buildAndAssertStatus(expectedStatus, createJob(j, agent, inputType, inputPath, fixture, policyName));
    }

    private static FreeStyleProject createJob(
            JenkinsRule j, DumbSlave agent, TestInputType inputType, String inputPath, Fixture fixture)
            throws Exception {
        return createJob(j, agent, inputType, inputPath, fixture, null);
    }

    private static FreeStyleProject createJob(
            JenkinsRule j,
            DumbSlave agent,
            TestInputType inputType,
            String inputPath,
            Fixture fixture,
            String policyName)
            throws Exception {
        FreeStyleProject job = j.createFreeStyleProject();
        job.setAssignedNode(agent);
        CloudAttackBuilder builder = new CloudAttackBuilder("approved-v1", inputType.name(), inputPath);
        builder.setPolicyInstallationName(policyName);
        job.getBuildersList().add(builder);
        FilePath workspace = agent.getWorkspaceFor(job);
        workspace.mkdirs();
        workspace.child(inputPath).write("{}", "UTF-8");
        if (fixture != null && !agent.toComputer().isUnix()) {
            workspace.child(".cloudattack-fixture.properties").write(fixture.properties(), "UTF-8");
        }
        return job;
    }

    private static void assertFailure(
            JenkinsRule j,
            DumbSlave agent,
            String version,
            String mode,
            int exitCode,
            String analysis,
            String gateMode,
            String decision,
            int findings,
            String expectedLog)
            throws Exception {
        Fixture fixture =
                installFixture(j, agent, version, mode, exitCode, analysis, gateMode, decision, findings, 120);
        FreeStyleBuild build = j.buildAndAssertStatus(
                Result.FAILURE, createJob(j, agent, TestInputType.IAM_JSON, "iam.json", fixture));
        j.assertLogContains(expectedLog, build);
        assertFalse(build.getLog().contains("execution=completed engineVersion="));
    }

    private static Fixture installFixture(
            JenkinsRule j,
            DumbSlave agent,
            String version,
            String mode,
            int exitCode,
            String analysis,
            String gateMode,
            String decision,
            int findings,
            int timeoutSeconds)
            throws Exception {
        return installFixture(
                j,
                agent,
                version,
                mode,
                exitCode,
                analysis,
                gateMode,
                decision,
                findings,
                timeoutSeconds,
                "HIGH",
                "block");
    }

    private static Fixture installFixture(
            JenkinsRule j,
            DumbSlave agent,
            String version,
            String mode,
            int exitCode,
            String analysis,
            String gateMode,
            String decision,
            int findings,
            int timeoutSeconds,
            String minimumSeverity,
            String incompletePolicy)
            throws Exception {
        FilePath executable;
        String sha;
        if (agent.toComputer().isUnix()) {
            String script = fixtureScript(
                    version, mode, exitCode, analysis, gateMode, decision, findings, minimumSeverity, incompletePolicy);
            executable = agent.getRootPath().child("cloudattack-fixture-" + System.nanoTime() + ".sh");
            executable.write(script, "UTF-8");
            executable.chmod(0700);
            sha = HexFormat.of()
                    .formatHex(MessageDigest.getInstance("SHA-256").digest(script.getBytes(StandardCharsets.UTF_8)));
        } else {
            executable = createWindowsFixtureExecutable(agent);
            sha = sha256(executable);
        }
        configureInstallation(j, "approved-v1", executable.getRemote(), "1.1.0", sha, timeoutSeconds);
        return new Fixture(
                executable,
                version,
                mode,
                exitCode,
                analysis,
                gateMode,
                decision,
                findings,
                minimumSeverity,
                incompletePolicy);
    }

    private static void configurePolicy(
            JenkinsRule j,
            DumbSlave agent,
            String name,
            String mode,
            String minimumSeverity,
            String incompleteAnalysis,
            String baselineFile,
            String baselineSha256,
            String exceptionsFile,
            String exceptionsSha256)
            throws Exception {
        FilePath directory = agent.getRootPath().child("cloudattack-policy-" + name);
        directory.mkdirs();
        CloudAttackPolicyInstallation policy = new CloudAttackPolicyInstallation(
                name,
                directory.getRemote(),
                mode,
                minimumSeverity,
                incompleteAnalysis,
                baselineFile,
                baselineSha256,
                exceptionsFile,
                exceptionsSha256);
        Jenkins.get()
                .getDescriptorByType(CloudAttackPolicyInstallation.DescriptorImpl.class)
                .setInstallations(policy);
    }

    private static FilePath createWindowsFixtureExecutable(DumbSlave agent) throws IOException, InterruptedException {
        byte[] fixtureClass;
        try (InputStream input = WindowsFixtureMain.class.getResourceAsStream("WindowsFixtureMain.class")) {
            if (input == null) {
                throw new IOException("Windows executor fixture class is missing from test output.");
            }
            fixtureClass = input.readAllBytes();
        }
        agent.getRootPath().act(new CreateWindowsFixtureCallable(fixtureClass, WindowsFixtureMain.class.getName()));
        return agent.getRootPath()
                .child("cloudattack-windows-fixture")
                .child("image")
                .child("cloudattack-fixture")
                .child("cloudattack-fixture.exe");
    }

    private static String sha256(FilePath file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream input = file.read()) {
            byte[] buffer = new byte[32 * 1024];
            int bytesRead;
            while ((bytesRead = input.read(buffer)) != -1) {
                digest.update(buffer, 0, bytesRead);
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    private static void configureInstallation(
            JenkinsRule j, String name, String executable, String expectedVersion, String sha256, int timeoutSeconds) {
        CloudAttackToolInstallation.DescriptorImpl descriptor =
                Jenkins.get().getDescriptorByType(CloudAttackToolInstallation.DescriptorImpl.class);
        descriptor.setInstallations(
                new CloudAttackToolInstallation(name, executable, expectedVersion, sha256, timeoutSeconds));
    }

    private static String fixtureScript(
            String version,
            String mode,
            int exitCode,
            String analysis,
            String gateMode,
            String decision,
            int findings,
            String minimumSeverity,
            String incompletePolicy) {
        String findingsJson =
                findings == 0 ? "[]" : "[{\"id\":\"synthetic-fixture\",\"resource\":\"FIXTURE_RAW_REPORT\"}]";
        String scanAction = switch (mode) {
            case "error" -> "exit 2";
            case "unexpected" -> "exit 7";
            case "malformed" -> "printf '%s\\n' 'not-json'";
            case "too-large" -> "head -c 16777217 /dev/zero";
            case "sleep-scan" -> "exec sleep 30";
            default -> "printf '%s\\n' '@REPORT@'";
        };
        String versionAction = switch (mode) {
            case "sleep-version" -> "touch .cloudattack-version-started; exec sleep 30";
            case "oversized-version" -> "head -c 6000 /dev/zero";
            default ->
                "printf 'cloudattack version " + version + " (revision fixture-revision, built fixture-build-date)\\n'";
        };
        String report =
                "{\"schema_version\":\"1.2\",\"tool\":{\"name\":\"cloudattack\",\"edition\":\"community\",\"version\":\"1.1.0\"},"
                        + "\"scan\":{\"source_type\":\"@SOURCE@\"},\"summary\":{\"total\":" + findings
                        + "},\"findings\":" + findingsJson
                        + ",\"analysis\":{\"status\":\"" + analysis + "\"},\"gate\":{\"mode\":\"" + gateMode
                        + "\",\"minimum_severity\":\"" + minimumSeverity.toUpperCase(java.util.Locale.ROOT)
                        + "\",\"incomplete_analysis\":\"" + incompletePolicy + "\",\"decision\":\"" + decision
                        + "\"},\"compatibility\":{\"engine_version\":\"1.1.0\",\"report_schema\":\"1.2\"},\"privacy\":{\"sensitive_values_redacted\":true}}";
        return """
                #!/bin/sh
                set -eu
                if [ "${1:-}" = "version" ]; then
                  @VERSION_ACTION@
                  exit 0
                fi
                [ "${1:-}" = "scan" ] || exit 8
                shift
                source=""
                config=""
                policy_mode=""
                minimum_severity=""
                incomplete_policy=""
                while [ "$#" -gt 0 ]; do
                  case "$1" in
                    --input) source="aws-iam-json"; input="$2"; shift 2 ;;
                    --terraform-plan) source="terraform-plan"; input="$2"; shift 2 ;;
                    --format) [ "$2" = "json" ]; shift 2 ;;
                    --config) config="$2"; [ -f "$config" ]; [ "$(cat "$config")" = "version: 1" ]; shift 2 ;;
                    --mode) policy_mode="$2"; shift 2 ;;
                    --minimum-severity) minimum_severity="$2"; shift 2 ;;
                    --incomplete-analysis) incomplete_policy="$2"; shift 2 ;;
                    --baseline|--exceptions) [ -f "$2" ]; shift 2 ;;
                    --redact-sensitive=true) shift ;;
                    *) exit 9 ;;
                  esac
                done
                [ -n "$source" ] && [ -f "$input" ] && [ -n "$config" ] || exit 10
                [ "$policy_mode" = '@POLICY_MODE@' ] || exit 11
                [ "$minimum_severity" = '@MINIMUM_SEVERITY@' ] || exit 12
                [ "$incomplete_policy" = '@INCOMPLETE_POLICY@' ] || exit 13
                @SCAN_ACTION@
                printf '%s\\n' 'FIXTURE_RAW_STDERR_SHOULD_NOT_APPEAR' >&2
                exit @EXIT_CODE@
                """.replace("@VERSION_ACTION@", versionAction)
                .replace("@SCAN_ACTION@", scanAction)
                .replace("@REPORT@", report)
                .replace("@SOURCE@", "'\"$source\"'")
                .replace("@POLICY_MODE@", gateMode)
                .replace("@MINIMUM_SEVERITY@", minimumSeverity.toLowerCase(java.util.Locale.ROOT))
                .replace("@INCOMPLETE_POLICY@", incompletePolicy)
                .replace("@EXIT_CODE@", Integer.toString(exitCode));
    }

    private record Fixture(
            FilePath executable,
            String version,
            String mode,
            int exitCode,
            String analysis,
            String gateMode,
            String decision,
            int findings,
            String minimumSeverity,
            String incompletePolicy) {
        String properties() {
            return "version=" + version + "\n"
                    + "mode=" + mode + "\n"
                    + "exitCode=" + exitCode + "\n"
                    + "analysis=" + analysis + "\n"
                    + "gateMode=" + gateMode + "\n"
                    + "minimumSeverity=" + minimumSeverity + "\n"
                    + "incompletePolicy=" + incompletePolicy + "\n"
                    + "decision=" + decision + "\n"
                    + "findings=" + findings + "\n";
        }
    }

    private enum TestInputType {
        IAM_JSON,
        TERRAFORM_PLAN_JSON
    }

    private static final class CreateSymlinkCallable implements ControllerToAgentFileCallable<Void> {
        private static final long serialVersionUID = 1L;
        private final String linkName;
        private final String targetPath;

        CreateSymlinkCallable(String linkName, String targetPath) {
            this.linkName = linkName;
            this.targetPath = targetPath;
        }

        @Override
        public Void invoke(File workspace, VirtualChannel channel) throws IOException {
            Path link = workspace.toPath().resolve(linkName);
            if (File.separatorChar == '\\') {
                Path log = workspace.toPath().resolve("junction-fixture.log");
                ProcessBuilder builder = new ProcessBuilder(
                        System.getenv().getOrDefault("ComSpec", "cmd.exe"),
                        "/d",
                        "/c",
                        "mklink",
                        "/J",
                        link.toString(),
                        targetPath);
                builder.redirectErrorStream(true).redirectOutput(log.toFile());
                try {
                    Process process = builder.start();
                    if (!process.waitFor(10, TimeUnit.SECONDS)) {
                        process.destroyForcibly();
                        throw new IOException("Timed out creating the test junction.");
                    }
                    if (process.exitValue() != 0 || !Files.exists(link)) {
                        throw new IOException("Could not create the test junction: " + Files.readString(log));
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IOException("Interrupted while creating the test junction.", e);
                }
            } else {
                Files.createSymbolicLink(link, Path.of(targetPath));
            }
            return null;
        }
    }

    private static final class CreateWindowsFixtureCallable implements ControllerToAgentFileCallable<Void> {
        private static final long serialVersionUID = 1L;
        private final byte[] fixtureClass;
        private final String mainClass;

        CreateWindowsFixtureCallable(byte[] fixtureClass, String mainClass) {
            this.fixtureClass = fixtureClass;
            this.mainClass = mainClass;
        }

        @Override
        public Void invoke(File workspace, VirtualChannel channel) throws IOException {
            Path root = workspace.toPath().resolve("cloudattack-windows-fixture");
            Path input = root.resolve("input");
            Path destination = root.resolve("image");
            Path executable = destination.resolve("cloudattack-fixture").resolve("cloudattack-fixture.exe");
            if (Files.isRegularFile(executable)) {
                return null;
            }

            Files.createDirectories(input);
            String classEntry = mainClass.replace('.', '/') + ".class";
            Path jar = input.resolve("cloudattack-fixture.jar");
            java.util.jar.Manifest manifest = new java.util.jar.Manifest();
            manifest.getMainAttributes().put(java.util.jar.Attributes.Name.MANIFEST_VERSION, "1.0");
            manifest.getMainAttributes().put(java.util.jar.Attributes.Name.MAIN_CLASS, mainClass);
            try (java.util.jar.JarOutputStream output =
                    new java.util.jar.JarOutputStream(Files.newOutputStream(jar), manifest)) {
                output.putNextEntry(new java.util.jar.JarEntry(classEntry));
                output.write(fixtureClass);
                output.closeEntry();
            }

            Path javaHome = Path.of(System.getProperty("java.home"));
            Path jpackage = javaHome.resolve("bin").resolve("jpackage.exe");
            if (!Files.isRegularFile(jpackage)) {
                throw new IOException("JDK jpackage.exe is required to create the Windows execution fixture.");
            }
            Path log = root.resolve("jpackage.log");
            Files.createDirectories(root);
            List<String> command = List.of(
                    jpackage.toString(),
                    "--type",
                    "app-image",
                    "--name",
                    "cloudattack-fixture",
                    "--dest",
                    destination.toString(),
                    "--input",
                    input.toString(),
                    "--main-jar",
                    jar.getFileName().toString(),
                    "--main-class",
                    mainClass,
                    "--win-console");
            Process process = new ProcessBuilder(command)
                    .redirectErrorStream(true)
                    .redirectOutput(log.toFile())
                    .start();
            try {
                if (!process.waitFor(2, TimeUnit.MINUTES)) {
                    process.destroyForcibly();
                    throw new IOException("Timed out building the Windows executor fixture.");
                }
            } catch (InterruptedException e) {
                process.destroyForcibly();
                Thread.currentThread().interrupt();
                throw new IOException("Interrupted while building the Windows executor fixture.", e);
            }
            if (process.exitValue() != 0 || !Files.isRegularFile(executable)) {
                throw new IOException("Could not build the Windows executor fixture: " + Files.readString(log));
            }
            return null;
        }
    }

    private static final class DeleteLinkCallable implements ControllerToAgentFileCallable<Void> {
        private static final long serialVersionUID = 1L;
        private final String linkName;

        DeleteLinkCallable(String linkName) {
            this.linkName = linkName;
        }

        @Override
        public Void invoke(File workspace, VirtualChannel channel) throws IOException {
            Files.deleteIfExists(workspace.toPath().resolve(linkName));
            return null;
        }
    }
}
