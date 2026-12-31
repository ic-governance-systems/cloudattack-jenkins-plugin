package io.jenkins.plugins.cloudattack;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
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
import java.io.OutputStream;
import java.io.Serial;
import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.TimeUnit;
import jenkins.agents.ControllerToAgentFileCallable;
import jenkins.model.Jenkins;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import net.sf.json.JSONSerializer;
import org.htmlunit.html.HtmlElement;
import org.htmlunit.html.HtmlInput;
import org.htmlunit.html.HtmlPage;
import org.htmlunit.html.HtmlSelect;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.JenkinsRule.WebClient;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

@WithJenkins
class LauncherEngineExecutorTest {
    @Test
    void toolsAndJobUiConfigurationSurvivesReloadAndRestartAndExecutesOnAgent(JenkinsRule j) throws Throwable {
        DumbSlave agent = createAgent(j);
        Fixture fixture = createFixture(
                j, agent, "1.1.0", "valid", 0, "complete", "report-only", "passed", 0, 120, "HIGH", "block");
        String fixtureSha256 = sha256(fixture.executable());
        FilePath policyDirectory = agent.getRootPath().child("cloudattack-policy-ui-roundtrip");
        policyDirectory.mkdirs();

        FreeStyleProject missingInstallationJob = j.createFreeStyleProject("missing-installation-ui-regression");
        missingInstallationJob.setAssignedNode(agent);
        missingInstallationJob.getBuildersList().add(new CloudAttackBuilder("", "IAM_JSON", "iam.json"));
        prepareWorkspace(agent, missingInstallationJob, fixture, "iam.json");
        FreeStyleBuild missingInstallation = j.buildAndAssertStatus(Result.FAILURE, missingInstallationJob);
        j.assertLogContains("configuration=installation-missing", missingInstallation);
        assertFalse(missingInstallation.getLog().contains("execution=completed engineVersion="));

        try (WebClient web = j.createWebClient()) {
            web.getOptions().setJavaScriptEnabled(true);
            HtmlPage toolsPage = web.goTo("configureTools/");
            assertTrue(toolsPage.asNormalizedText().contains("CloudAttack Community CLI"));
            assertTrue(toolsPage.asNormalizedText().contains("CloudAttack Security Policy"));

            HtmlElement addCli = toolsPage.getFirstByXPath(
                    "//*[self::button or self::a or self::input][contains(., 'Add CloudAttack Community CLI') or @value='Add CloudAttack Community CLI']");
            assertNotNull(addCli, "CLI add control is present on the real global Tools page");
            addCli.click();
            web.waitForBackgroundJavaScript(3000);
            toolsPage = currentPage(web, toolsPage);

            HtmlElement addPolicy = toolsPage.getFirstByXPath(
                    "//*[self::button or self::a or self::input][contains(., 'Add CloudAttack Security Policy') or @value='Add CloudAttack Security Policy']");
            assertNotNull(addPolicy, "policy add control is present alongside the CLI tool");
            addPolicy.click();
            web.waitForBackgroundJavaScript(3000);
            toolsPage = currentPage(web, toolsPage);

            HtmlElement cliRow = toolsPage.getFirstByXPath(
                    "//div[contains(@class,'repeated-chunk')][.//div[contains(@class,'jenkins-form-label') and normalize-space(.)='Installation name']]");
            HtmlElement policyRow = toolsPage.getFirstByXPath(
                    "//div[contains(@class,'repeated-chunk')][.//div[contains(@class,'jenkins-form-label') and normalize-space(.)='Policy name']]");
            assertNotNull(cliRow, "CLI add control renders its fields");
            assertNotNull(policyRow, "policy add control renders its fields");
            assertEquals(5, cliRow.getByXPath(".//input").size(), "all five CLI fields render");
            assertEquals(6, policyRow.getByXPath(".//input[@type='text']").size(), "policy fields render");
            setInputs(cliRow, "ui-roundtrip-cli", fixture.executable().getRemote(), "1.1.0", fixtureSha256, "120");
            setInputs(policyRow, "ui-roundtrip-policy", policyDirectory.getRemote(), "", "", "", "");
            setSelected(policyRow, "mode", "report-only");
            setSelected(policyRow, "minimumSeverity", "HIGH");
            setSelected(policyRow, "incompleteAnalysis", "block");

            HtmlElement saveTools = toolsPage.getFirstByXPath(
                    "//button[@name='Submit' or normalize-space()='Save'] | //input[@name='Submit' or @value='Save']");
            assertNotNull(saveTools, "real global Tools page has a save control");
            saveTools.click();
        }

        CloudAttackToolInstallation savedCli = j.jenkins
                .getDescriptorByType(CloudAttackToolInstallation.DescriptorImpl.class)
                .findInstallation("ui-roundtrip-cli");
        assertNotNull(savedCli, "CLI created through the global Tools page is saved");
        assertEquals(fixture.executable().getRemote(), savedCli.getHome());
        assertEquals("1.1.0", savedCli.getExpectedVersion());
        assertEquals(fixtureSha256, savedCli.getExpectedSha256());
        assertEquals(120, savedCli.getTimeoutSeconds());
        CloudAttackPolicyInstallation savedPolicy = j.jenkins
                .getDescriptorByType(CloudAttackPolicyInstallation.DescriptorImpl.class)
                .findInstallation("ui-roundtrip-policy");
        assertNotNull(savedPolicy, "policy created alongside the CLI is saved");

        FreeStyleProject job = j.createFreeStyleProject("ui-roundtrip-execution");
        job.setAssignedNode(agent);
        job.getBuildersList().add(new CloudAttackBuilder("", "IAM_JSON", "iam.json"));
        prepareWorkspace(agent, job, fixture, "iam.json");
        FreeStyleProject legacyJob = j.createFreeStyleProject("caj2-legacy-job");
        legacyJob.getBuildersList().add(new CloudAttackBuilder("ui-roundtrip-cli", "IAM_JSON", "iam.json"));

        try (WebClient web = j.createWebClient()) {
            web.getOptions().setJavaScriptEnabled(true);
            HtmlPage toolsPage = web.goTo("configureTools/");
            HtmlElement cliRow = toolsPage.getFirstByXPath(
                    "//div[contains(@class,'repeated-chunk')][.//div[contains(@class,'jenkins-form-label') and normalize-space(.)='Installation name']]");
            HtmlElement policyRow = toolsPage.getFirstByXPath(
                    "//div[contains(@class,'repeated-chunk')][.//div[contains(@class,'jenkins-form-label') and normalize-space(.)='Policy name']]");
            assertNotNull(cliRow, "saved global CLI row renders after reload");
            assertNotNull(policyRow, "saved global policy row renders after reload");
            assertInputs(cliRow, "ui-roundtrip-cli", fixture.executable().getRemote(), "1.1.0", fixtureSha256, "120");
            assertInputs(policyRow, "ui-roundtrip-policy", policyDirectory.getRemote(), "", "", "", "");
            assertSelected(policyRow, "mode", "report-only");
            assertSelected(policyRow, "minimumSeverity", "HIGH");
            assertSelected(policyRow, "incompleteAnalysis", "block");

            HtmlPage jobPage = web.goTo("job/ui-roundtrip-execution/configure");
            web.waitForBackgroundJavaScript(3000);
            HtmlSelect cliPicker = jobPage.getFirstByXPath("//select[contains(@name, 'installationName')]");
            HtmlSelect policyPicker = jobPage.getFirstByXPath("//select[contains(@name, 'policyInstallationName')]");
            HtmlSelect inputTypePicker = jobPage.getFirstByXPath("//select[contains(@name, 'inputType')]");
            assertContainsOption(cliPicker, "ui-roundtrip-cli");
            assertContainsOption(policyPicker, "ui-roundtrip-policy");
            assertContainsOption(inputTypePicker, "IAM_JSON");
            cliPicker.getOptionByValue("ui-roundtrip-cli").setSelected(true);
            policyPicker.getOptionByValue("ui-roundtrip-policy").setSelected(true);
            inputTypePicker.getOptionByValue("IAM_JSON").setSelected(true);
            HtmlInput inputPath = jobPage.getFirstByXPath("//input[contains(@name, 'inputPath')]");
            assertNotNull(inputPath, "workspace-relative input field renders");
            inputPath.setValueAttribute("iam.json");

            HtmlElement saveJob = jobPage.getFirstByXPath(
                    "//button[@name='Submit' or normalize-space()='Save'] | //input[@name='Submit' or @value='Save']");
            assertNotNull(saveJob, "job configuration save control is present");
            saveJob.click();
            jobPage = web.goTo("job/ui-roundtrip-execution/configure");
            web.waitForBackgroundJavaScript(3000);
            assertSelected(jobPage, "installationName", "ui-roundtrip-cli");
            assertSelected(jobPage, "policyInstallationName", "ui-roundtrip-policy");
            assertSelected(jobPage, "inputType", "IAM_JSON");
            assertEquals(
                    "iam.json",
                    jobPage.<HtmlInput>getFirstByXPath("//input[contains(@name, 'inputPath')]")
                            .getValueAttribute());

            HtmlPage legacyJobPage = web.goTo("job/caj2-legacy-job/configure");
            web.waitForBackgroundJavaScript(3000);
            assertSelected(legacyJobPage, "installationName", "ui-roundtrip-cli");
            assertSelected(legacyJobPage, "policyInstallationName", "");
            HtmlElement saveLegacyJob = legacyJobPage.getFirstByXPath(
                    "//button[@name='Submit' or normalize-space()='Save'] | //input[@name='Submit' or @value='Save']");
            assertNotNull(saveLegacyJob, "legacy CAJ2 job configuration can be saved in the current UI");
            saveLegacyJob.click();
            legacyJobPage = web.goTo("job/caj2-legacy-job/configure");
            web.waitForBackgroundJavaScript(3000);
            assertSelected(legacyJobPage, "installationName", "ui-roundtrip-cli");
            assertSelected(legacyJobPage, "policyInstallationName", "");
        }

        CloudAttackBuilder persistedBuilder = job.getBuildersList().get(CloudAttackBuilder.class);
        assertEquals("ui-roundtrip-cli", persistedBuilder.getInstallationName());
        assertEquals("ui-roundtrip-policy", persistedBuilder.getPolicyInstallationName());
        assertEquals("IAM_JSON", persistedBuilder.getInputType());
        assertEquals("iam.json", persistedBuilder.getInputPath());

        j.restart();

        CloudAttackToolInstallation restartedCli = Jenkins.get()
                .getDescriptorByType(CloudAttackToolInstallation.DescriptorImpl.class)
                .findInstallation("ui-roundtrip-cli");
        CloudAttackPolicyInstallation restartedPolicy = Jenkins.get()
                .getDescriptorByType(CloudAttackPolicyInstallation.DescriptorImpl.class)
                .findInstallation("ui-roundtrip-policy");
        assertNotNull(restartedCli, "global CLI installation survives controller restart");
        assertNotNull(restartedPolicy, "global policy installation survives controller restart");
        FreeStyleProject restartedJob =
                Jenkins.get().getItemByFullName("ui-roundtrip-execution", FreeStyleProject.class);
        assertNotNull(restartedJob, "job survives controller restart");
        CloudAttackBuilder restartedBuilder = restartedJob.getBuildersList().get(CloudAttackBuilder.class);
        assertEquals("ui-roundtrip-cli", restartedBuilder.getInstallationName());
        assertEquals("ui-roundtrip-policy", restartedBuilder.getPolicyInstallationName());
        assertEquals("IAM_JSON", restartedBuilder.getInputType());
        assertEquals("iam.json", restartedBuilder.getInputPath());
        FreeStyleProject restartedLegacyJob =
                Jenkins.get().getItemByFullName("caj2-legacy-job", FreeStyleProject.class);
        assertNotNull(restartedLegacyJob, "legacy CAJ2 job survives controller restart");
        CloudAttackBuilder restartedLegacyBuilder =
                restartedLegacyJob.getBuildersList().get(CloudAttackBuilder.class);
        assertEquals("ui-roundtrip-cli", restartedLegacyBuilder.getInstallationName());
        assertNull(restartedLegacyBuilder.getPolicyInstallationName(), "CAJ2 jobs retain built-in policy defaults");
        assertEquals("IAM_JSON", restartedLegacyBuilder.getInputType());
        assertEquals("iam.json", restartedLegacyBuilder.getInputPath());

        try (WebClient web = j.createWebClient()) {
            web.getOptions().setJavaScriptEnabled(true);
            HtmlPage toolsPage = web.goTo("configureTools/");
            HtmlElement cliRow = toolsPage.getFirstByXPath(
                    "//div[contains(@class,'repeated-chunk')][.//div[contains(@class,'jenkins-form-label') and normalize-space(.)='Installation name']]");
            HtmlElement policyRow = toolsPage.getFirstByXPath(
                    "//div[contains(@class,'repeated-chunk')][.//div[contains(@class,'jenkins-form-label') and normalize-space(.)='Policy name']]");
            assertInputs(cliRow, "ui-roundtrip-cli", fixture.executable().getRemote(), "1.1.0", fixtureSha256, "120");
            assertInputs(policyRow, "ui-roundtrip-policy", policyDirectory.getRemote(), "", "", "", "");

            HtmlPage jobPage = web.goTo("job/ui-roundtrip-execution/configure");
            assertSelected(jobPage, "installationName", "ui-roundtrip-cli");
            assertSelected(jobPage, "policyInstallationName", "ui-roundtrip-policy");
        }

        FreeStyleBuild executed = j.buildAndAssertStatus(Result.SUCCESS, restartedJob);
        j.assertLogContains("execution=completed engineVersion=1.1.0 analysis=complete findings=0", executed);
        j.assertLogContains("policy=ui-roundtrip-policy policyMode=report-only", executed);
    }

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
        CloudAttackRunAction.ScanRecord zeroReport =
                zeroFindings.getAction(CloudAttackRunAction.class).getScans().get(0);
        assertEquals(0, zeroReport.getFindingCount());
        assertTrue(zeroReport.isCompleteAssessment());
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
        CloudAttackRunAction.ScanRecord blockedReport =
                build.getAction(CloudAttackRunAction.class).getScans().get(0);
        assertEquals("GATE_BLOCKED", blockedReport.getStatus());
        assertTrue(blockedReport.isCompleteAssessment(), "a complete gate-blocked scan remains a valid assessment");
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

        baseline.write("{\"version\":1,\"entries\":[{\"id\":\"tampered\"}]}", "UTF-8");
        FreeStyleBuild baselineTampered =
                runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", fixture, Result.FAILURE, "pinned-policy");
        j.assertLogContains("engineDiagnostic=trusted-baseline-validation-failed", baselineTampered);
        assertFalse(baselineTampered.getLog().contains("tampered"));

        baseline.write("{\"version\":1,\"entries\":[]}", "UTF-8");
        configurePolicy(
                j, agent, "pinned-policy", "report-only", "HIGH", "block", "baseline.json", "0".repeat(64), null, null);
        FreeStyleBuild baselineDigestMismatch =
                runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", fixture, Result.FAILURE, "pinned-policy");
        assertEquals(Result.FAILURE, baselineDigestMismatch.getResult());
        j.assertLogContains("execution=error exitCode=-1", baselineDigestMismatch);
        j.assertLogContains("engineDiagnostic=trusted-baseline-validation-failed", baselineDigestMismatch);

        FilePath exceptions = directory.child("exceptions.json");
        exceptions.write("{\"version\":1,\"exceptions\":[]}", "UTF-8");
        String exceptionsSha = sha256(exceptions);
        configurePolicy(
                j,
                agent,
                "pinned-policy",
                "report-only",
                "HIGH",
                "block",
                null,
                null,
                "exceptions.json",
                exceptionsSha);
        exceptions.write("{\"version\":1,\"exceptions\":[{\"reason\":\"tampered\"}]}", "UTF-8");
        FreeStyleBuild exceptionTampered =
                runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", fixture, Result.FAILURE, "pinned-policy");
        j.assertLogContains("engineDiagnostic=trusted-exception-validation-failed", exceptionTampered);
        assertFalse(exceptionTampered.getLog().contains("tampered"));

        configurePolicy(
                j,
                agent,
                "pinned-policy",
                "report-only",
                "HIGH",
                "block",
                null,
                null,
                "missing-exceptions.json",
                "a".repeat(64));
        FreeStyleBuild exceptionMissing =
                runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", fixture, Result.FAILURE, "pinned-policy");
        j.assertLogContains("execution=error exitCode=-1", exceptionMissing);
        j.assertLogContains("engineDiagnostic=trusted-exception-validation-failed", exceptionMissing);
        assertFalse(exceptionMissing.getLog().contains("missing-exceptions.json"));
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
        assertTrue(LauncherEngineExecutor.hasSafeJsonNesting(
                "{\"text\":\"[[[not nesting]\",\"items\":[0]}".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        assertFalse(LauncherEngineExecutor.hasSafeJsonNesting(
                ("[".repeat(65) + "0" + "]".repeat(65)).getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        assertNull(LauncherEngineExecutor.decodeUtf8(new byte[] {(byte) 0xc3, (byte) 0x28}));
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

        if (agent.toComputer().isUnix()) {
            Fixture nonExecutableFixture =
                    installFixture(j, agent, "1.1.0", "valid", 0, "complete", "report-only", "passed", 0, 120);
            nonExecutableFixture.executable().chmod(0600);
            FreeStyleBuild nonExecutableBuild =
                    runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", nonExecutableFixture, Result.FAILURE);
            j.assertLogContains("engineDiagnostic=trusted-executable-verification-failed", nonExecutableBuild);
            assertFalse(nonExecutableBuild.getLog().contains("execution=completed"));
        }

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
        CloudAttackRunAction.ScanRecord incompleteReport =
                incomplete.getAction(CloudAttackRunAction.class).getScans().get(0);
        assertEquals("INCOMPLETE", incompleteReport.getStatus());
        assertFalse(incompleteReport.isCompleteAssessment());

        Fixture excessiveFixture =
                installFixture(j, agent, "1.1.0", "too-large", 0, "complete", "report-only", "passed", 0, 120);
        FreeStyleBuild excessive =
                runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", excessiveFixture, Result.FAILURE);
        assertEquals(Result.FAILURE, excessive.getResult());
        j.assertLogContains("execution=error exitCode=0", excessive);
        CloudAttackRunAction.ScanRecord errorReport =
                excessive.getAction(CloudAttackRunAction.class).getScans().get(0);
        assertEquals("ERROR", errorReport.getStatus());
        assertFalse(errorReport.isCompleteAssessment());
    }

    @Test
    void contradictoryReportSummaryIsNotPersistedAsAnAssessment(JenkinsRule j) throws Exception {
        DumbSlave agent = createAgent(j);
        Fixture fixture =
                installFixture(j, agent, "1.1.0", "contradictory", 0, "complete", "report-only", "passed", 1, 120);

        FreeStyleBuild build = runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", fixture, Result.FAILURE);

        j.assertLogContains("engineDiagnostic=engine-report-invalid", build);
        CloudAttackRunAction action = build.getAction(CloudAttackRunAction.class);
        assertNotNull(action, "an invalid report still leaves a sanitized failed-scan record");
        assertEquals("ERROR", action.getScans().get(0).getStatus());
        assertFalse(action.getScans().get(0).isCompleteAssessment());
        assertTrue(action.getScans().get(0).getFindings().isEmpty());
    }

    @Test
    void agentAcceptsInternalSymbolicLinkAndRejectsExternalEscape(JenkinsRule j) throws Exception {
        DumbSlave agent = createAgent(j);
        FilePath workspace = agent.getRootPath().child("path-check-workspace");
        workspace.mkdirs();
        assertThrows(IOException.class, () -> AgentFiles.validateInput(workspace, "missing.json"));

        FilePath internal = workspace.child("internal-target");
        internal.mkdirs();
        internal.child("inside-input.json").write("{}", "UTF-8");
        workspace.act(new CreateSymlinkCallable("inside", internal.getRemote()));
        try {
            assertTrue(workspace.child("inside").exists(), "the internal link fixture was not created");
            assertEquals(
                    2,
                    AgentFiles.validateInput(workspace, "inside/inside-input.json")
                            .size(),
                    "a link that resolves to a regular file inside the workspace is valid");
        } finally {
            workspace.act(new DeleteLinkCallable("inside"));
        }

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
        assertEquals(Result.ABORTED, build.getResult(), String.join("\n", build.getLog()));
        assertEquals(
                "NOT_RUN",
                build.getAction(CloudAttackRunAction.class).getScans().get(0).getStatus(),
                "the interrupted scan is persisted as not performed");
    }

    @Test
    void interruptionDuringScannerExecutionCancelsAndDoesNotPersistSuccess(JenkinsRule j) throws Exception {
        DumbSlave agent = createAgent(j);
        Fixture fixture =
                installFixture(j, agent, "1.1.0", "sleep-scan", 0, "complete", "report-only", "passed", 0, 120);
        FreeStyleProject job = createJob(j, agent, TestInputType.IAM_JSON, "iam.json", fixture);
        FilePath workspace = agent.getWorkspaceFor(job);

        var future = job.scheduleBuild2(0);
        FreeStyleBuild build = future.waitForStart();
        awaitFile(workspace.child(".cloudattack-scan-started"));
        build.getExecutor().interrupt();
        FreeStyleBuild aborted = future.get(15, TimeUnit.SECONDS);

        assertEquals(Result.ABORTED, aborted.getResult());
        CloudAttackRunAction action = aborted.getAction(CloudAttackRunAction.class);
        assertNotNull(action);
        assertNotEquals("COMPLETE", action.getScans().get(0).getStatus());
        assertFalse(action.getScans().get(0).isCompleteAssessment());
    }

    @Test
    void multipleCloudAttackStepsRetainSeparateReports(JenkinsRule j) throws Exception {
        DumbSlave agent = createAgent(j);
        Fixture fixture = installFixture(j, agent, "1.1.0", "valid", 0, "complete", "report-only", "passed", 0, 120);
        FreeStyleProject job = createJob(j, agent, TestInputType.TERRAFORM_PLAN_JSON, "first plan.json", fixture);
        FilePath workspace = agent.getWorkspaceFor(job);
        workspace.child("iam second.json").write("{}", "UTF-8");
        job.getBuildersList().add(new CloudAttackBuilder("approved-v1", "IAM_JSON", "iam second.json"));

        FreeStyleBuild build = j.buildAndAssertStatus(Result.SUCCESS, job);

        CloudAttackRunAction action = build.getAction(CloudAttackRunAction.class);
        assertNotNull(action, "each completed CloudAttack step is associated with the build");
        assertEquals(2, action.getScans().size(), "a later scan must not replace an earlier scan report");
        assertEquals("COMPLETE", action.getScans().get(0).getStatus());
        assertEquals("TERRAFORM_PLAN_JSON", action.getScans().get(0).getInputType());
        assertEquals("COMPLETE", action.getScans().get(1).getStatus());
        assertEquals("IAM_JSON", action.getScans().get(1).getInputType());
    }

    @Test
    void concurrentBuildsKeepPoliciesAndReportsIsolatedAcrossAgents(JenkinsRule j) throws Exception {
        String twoExecutorAgentRoot = new File(j.jenkins.getRootDir(), "agents/caj5-two-executors").getAbsolutePath();
        DumbSlave firstAgent = new DumbSlave(
                "caj5-two-executors",
                "CAJ5 concurrent scan Harness agent",
                twoExecutorAgentRoot,
                "2",
                hudson.model.Node.Mode.NORMAL,
                "cloudattack-caj5-concurrent",
                j.createComputerLauncher(null),
                hudson.slaves.RetentionStrategy.NOOP);
        j.jenkins.addNode(firstAgent);
        j.waitOnline(firstAgent);
        assertEquals(2, firstAgent.toComputer().getNumExecutors(), "the shared agent must expose both executors");
        DumbSlave secondAgent = createAgent(j);
        Fixture firstMonitor = createFixture(
                j,
                firstAgent,
                "1.1.0",
                "barrier-scan",
                0,
                "complete",
                "report-only",
                "passed",
                1,
                120,
                "HIGH",
                "block");
        Fixture firstStrict = createFixture(
                j, firstAgent, "1.1.0", "barrier-scan", 1, "complete", "all", "blocked", 1, 120, "HIGH", "block");
        Fixture secondMonitor = createFixture(
                j,
                secondAgent,
                "1.1.0",
                "barrier-scan",
                0,
                "complete",
                "report-only",
                "passed",
                2,
                120,
                "HIGH",
                "block");
        CloudAttackToolInstallation.DescriptorImpl tools =
                j.jenkins.getDescriptorByType(CloudAttackToolInstallation.DescriptorImpl.class);
        tools.setInstallations(
                new CloudAttackToolInstallation(
                        "parallel-monitor-first",
                        firstMonitor.executable().getRemote(),
                        "1.1.0",
                        sha256(firstMonitor.executable()),
                        120),
                new CloudAttackToolInstallation(
                        "parallel-strict-first",
                        firstStrict.executable().getRemote(),
                        "1.1.0",
                        sha256(firstStrict.executable()),
                        120),
                new CloudAttackToolInstallation(
                        "parallel-monitor-second",
                        secondMonitor.executable().getRemote(),
                        "1.1.0",
                        sha256(secondMonitor.executable()),
                        120));
        tools.save();
        FilePath policyDirectory = firstAgent.getRootPath().child("cloudattack-policy-parallel-strict");
        policyDirectory.mkdirs();
        CloudAttackPolicyInstallation.DescriptorImpl policies =
                j.jenkins.getDescriptorByType(CloudAttackPolicyInstallation.DescriptorImpl.class);
        policies.setInstallations(new CloudAttackPolicyInstallation(
                "parallel-strict-policy", policyDirectory.getRemote(), "all", "HIGH", "block", null, null, null, null));
        policies.save();

        FreeStyleProject monitorFirstJob =
                parallelJob(j, firstAgent, "parallel-monitor-first", null, "monitor-first.json");
        FreeStyleProject strictFirstJob =
                parallelJob(j, firstAgent, "parallel-strict-first", "parallel-strict-policy", "strict-first.json");
        FreeStyleProject monitorSecondJob =
                parallelJob(j, secondAgent, "parallel-monitor-second", null, "monitor-second.json");
        prepareWorkspace(firstAgent, monitorFirstJob, firstMonitor, "monitor-first.json");
        prepareWorkspace(firstAgent, strictFirstJob, firstStrict, "strict-first.json");
        prepareWorkspace(secondAgent, monitorSecondJob, secondMonitor, "monitor-second.json");

        var monitorFirstFuture = monitorFirstJob.scheduleBuild2(0);
        var strictFirstFuture = strictFirstJob.scheduleBuild2(0);
        var monitorSecondFuture = monitorSecondJob.scheduleBuild2(0);
        FreeStyleBuild monitorFirstBuild = monitorFirstFuture.waitForStart();
        FreeStyleBuild strictFirstBuild = strictFirstFuture.waitForStart();
        FreeStyleBuild monitorSecondBuild = monitorSecondFuture.waitForStart();
        FilePath monitorFirstWorkspace = firstAgent.getWorkspaceFor(monitorFirstJob);
        FilePath strictFirstWorkspace = firstAgent.getWorkspaceFor(strictFirstJob);
        FilePath monitorSecondWorkspace = secondAgent.getWorkspaceFor(monitorSecondJob);
        try {
            awaitFile(monitorFirstWorkspace.child(".cloudattack-scan-started"));
            awaitFile(strictFirstWorkspace.child(".cloudattack-scan-started"));
            awaitFile(monitorSecondWorkspace.child(".cloudattack-scan-started"));
        } finally {
            releaseBarrier(monitorFirstWorkspace);
            releaseBarrier(strictFirstWorkspace);
            releaseBarrier(monitorSecondWorkspace);
        }
        j.waitForCompletion(monitorFirstBuild);
        j.waitForCompletion(strictFirstBuild);
        j.waitForCompletion(monitorSecondBuild);

        assertEquals(Result.SUCCESS, monitorFirstBuild.getResult(), String.join("\n", monitorFirstBuild.getLog()));
        assertEquals(Result.FAILURE, strictFirstBuild.getResult(), String.join("\n", strictFirstBuild.getLog()));
        assertEquals(Result.SUCCESS, monitorSecondBuild.getResult(), String.join("\n", monitorSecondBuild.getLog()));
        assertScan(monitorFirstBuild, "COMPLETE", "Built-in defaults", 1);
        assertScan(strictFirstBuild, "GATE_BLOCKED", "parallel-strict-policy", 1);
        assertScan(monitorSecondBuild, "COMPLETE", "Built-in defaults", 2);
    }

    @Test
    void agentDisconnectDuringScanFailsClosedAndAgentCanRunAgain(JenkinsRule j) throws Exception {
        DumbSlave agent = createAgent(j);
        Fixture interruptedFixture =
                installFixture(j, agent, "1.1.0", "barrier-scan", 0, "complete", "report-only", "passed", 1, 120);
        FreeStyleProject interruptedJob = createJob(j, agent, TestInputType.IAM_JSON, "iam.json", interruptedFixture);
        var future = interruptedJob.scheduleBuild2(0);
        FreeStyleBuild interruptedBuild = future.waitForStart();
        FilePath workspace = agent.getWorkspaceFor(interruptedJob);
        awaitFile(workspace.child(".cloudattack-scan-started"));
        try {
            agent.toComputer().disconnect().get(15, TimeUnit.SECONDS);
            agent.toComputer().waitUntilOffline();
            agent.toComputer().connect(false).get(30, TimeUnit.SECONDS);
            agent.toComputer().waitUntilOnline();
        } finally {
            if (agent.toComputer().isOnline()) {
                releaseBarrier(agent.getWorkspaceFor(interruptedJob));
            }
        }
        FreeStyleBuild completedAttempt = future.get(40, TimeUnit.SECONDS);
        CloudAttackRunAction disconnectedAction = completedAttempt.getAction(CloudAttackRunAction.class);
        assertNotNull(disconnectedAction);
        if (completedAttempt.getResult() == Result.SUCCESS) {
            assertEquals("COMPLETE", disconnectedAction.getScans().get(0).getStatus());
            assertTrue(disconnectedAction.getScans().get(0).isCompleteAssessment());
        } else {
            assertNotEquals("COMPLETE", disconnectedAction.getScans().get(0).getStatus());
            assertFalse(disconnectedAction.getScans().get(0).isCompleteAssessment());
        }

        Fixture recoveredFixture =
                installFixture(j, agent, "1.1.0", "valid", 0, "complete", "report-only", "passed", 0, 120);
        FreeStyleBuild recovered =
                runBuild(j, agent, TestInputType.IAM_JSON, "iam.json", recoveredFixture, Result.SUCCESS);
        assertScan(recovered, "COMPLETE", "Built-in defaults", 0);
    }

    @Test
    void realV110EngineAnalyzesPinnedTerraformFixturesOnRemoteAgent(JenkinsRule j) throws Exception {
        String configuredEngine = System.getProperty("cloudattack.test.engine");
        assertNotNull(configuredEngine, "Set -Dcloudattack.test.engine to the platform's pinned v1.1.0 CLI binary.");
        File localEngine = new File(configuredEngine);
        assertTrue(localEngine.isFile(), "The configured pinned v1.1.0 CLI binary must exist.");

        DumbSlave agent = createAgent(j);
        FilePath executable = agent.getRootPath()
                .child("cloudattack-real-terraform-engine")
                .child(agent.toComputer().isUnix() ? "cloudattack" : "cloudattack.exe");
        executable.getParent().mkdirs();
        try (InputStream source = Files.newInputStream(localEngine.toPath());
                OutputStream target = executable.write()) {
            source.transferTo(target);
        }
        if (agent.toComputer().isUnix()) {
            executable.chmod(0755);
        }
        configureInstallation(
                j, "real-engine-terraform-v110", executable.getRemote(), "1.1.0", sha256(executable), 120);

        String safeInputPath = "plans with spaces/\u03c0-safe-plan.json";
        FreeStyleProject safeJob = createRealEngineTerraformJob(j, agent, "real-engine-safe-terraform", safeInputPath);
        FilePath safeInput = agent.getWorkspaceFor(safeJob).child(safeInputPath);
        copyTestResource("real-engine-terraform-safe-plan.json", safeInput);
        setReadOnly(safeInput, true, agent.toComputer().isUnix());
        try {
            FreeStyleBuild safe = j.buildAndAssertStatus(Result.SUCCESS, safeJob);
            assertScan(safe, "COMPLETE", "Built-in defaults", 0);
            assertEquals(
                    "TERRAFORM_PLAN_JSON",
                    safe.getAction(CloudAttackRunAction.class).getScans().get(0).getInputType());
        } finally {
            setReadOnly(safeInput, false, agent.toComputer().isUnix());
        }

        configurePolicy(j, agent, "real-terraform-strict", "all", "LOW", "block", null, null, null, null);

        FreeStyleProject trustJob =
                createRealEngineTerraformJob(j, agent, "real-engine-trust-terraform", "trust-plan.json");
        trustJob.getBuildersList().get(CloudAttackBuilder.class).setPolicyInstallationName("real-terraform-strict");
        copyTestResource(
                "real-engine-terraform-trust-plan.json",
                agent.getWorkspaceFor(trustJob).child("trust-plan.json"));
        FreeStyleBuild blocked = j.buildAndAssertStatus(Result.FAILURE, trustJob);
        assertScan(blocked, "GATE_BLOCKED", "real-terraform-strict", -1);
        assertTrue(
                blocked.getAction(CloudAttackRunAction.class).getScans().get(0).getFindingCount() > 0);
        assertTrue(
                blocked.getAction(CloudAttackRunAction.class).getScans().get(0).isCompleteAssessment());

        FreeStyleProject incompleteJob =
                createRealEngineTerraformJob(j, agent, "real-engine-incomplete-terraform", "incomplete-plan.json");
        incompleteJob
                .getBuildersList()
                .get(CloudAttackBuilder.class)
                .setPolicyInstallationName("real-terraform-strict");
        copyTestResource(
                "real-engine-terraform-incomplete-plan.json",
                agent.getWorkspaceFor(incompleteJob).child("incomplete-plan.json"));
        FreeStyleBuild incomplete = j.buildAndAssertStatus(Result.FAILURE, incompleteJob);
        assertScan(incomplete, "INCOMPLETE", "real-terraform-strict", -1);
        assertFalse(incomplete
                .getAction(CloudAttackRunAction.class)
                .getScans()
                .get(0)
                .isCompleteAssessment());

        FreeStyleProject malformedJob =
                createRealEngineTerraformJob(j, agent, "real-engine-malformed-terraform", "malformed-plan.json");
        malformedJob.getBuildersList().get(CloudAttackBuilder.class).setPolicyInstallationName("real-terraform-strict");
        copyTestResource(
                "real-engine-terraform-malformed-plan.json",
                agent.getWorkspaceFor(malformedJob).child("malformed-plan.json"));
        FreeStyleBuild malformed = j.buildAndAssertStatus(Result.FAILURE, malformedJob);
        assertScan(malformed, "ERROR", "real-terraform-strict", -1);
        assertFalse(malformed
                .getAction(CloudAttackRunAction.class)
                .getScans()
                .get(0)
                .isCompleteAssessment());
        assertFalse(malformed.getLog().contains("FIXTURE_RAW_STDERR"));
    }

    @Test
    void realV110EngineStrictExceptionsAndMisboundBaselineAreDiagnosed(JenkinsRule j) throws Exception {
        String configuredEngine = System.getProperty("cloudattack.test.engine");
        assertNotNull(configuredEngine, "Set -Dcloudattack.test.engine to the platform's v1.1.0 CLI binary.");
        File localEngine = new File(configuredEngine);
        assertTrue(localEngine.isFile(), "The configured v1.1.0 CLI binary must exist.");

        DumbSlave agent = createAgent(j);
        FilePath executable = agent.getRootPath()
                .child("cloudattack-real-engine")
                .child(agent.toComputer().isUnix() ? "cloudattack" : "cloudattack.exe");
        executable.getParent().mkdirs();
        try (InputStream source = Files.newInputStream(localEngine.toPath());
                OutputStream target = executable.write()) {
            source.transferTo(target);
        }
        if (agent.toComputer().isUnix()) {
            executable.chmod(0755);
        }
        configureInstallation(j, "real-engine-v110", executable.getRemote(), "1.1.0", sha256(executable), 120);

        FilePath policyDirectory = agent.getRootPath().child("cloudattack-policy-real-engine-strict");
        policyDirectory.mkdirs();
        configurePolicy(j, agent, "real-engine-strict", "all", "LOW", "block", null, null, null, null);
        FreeStyleProject job = j.createFreeStyleProject("real-engine-strict-policy");
        job.setAssignedNode(agent);
        configureBuilderThroughUi(
                j, job.getName(), "real-engine-v110", "real-engine-strict", "IAM_JSON", "iam-policy.json");

        FilePath workspace = agent.getWorkspaceFor(job);
        workspace.mkdirs();
        // Source: cloudattack-community v1.1.0 examples/iam.json at commit 9586aa2f8de4384cd915946ffe42acc2bffae3ff.
        try (InputStream resource = getClass().getResourceAsStream("real-engine-iam.json")) {
            assertNotNull(resource, "The pinned v1.1.0 IAM example is on the test classpath.");
            try (OutputStream target = workspace.child("iam-policy.json").write()) {
                resource.transferTo(target);
            }
        }
        FilePath config = workspace.createTextTempFile("cloudattack-policy-", ".yml", "version: 1\n", false);

        try {
            configurePolicy(j, agent, "real-engine-strict", "all", "LOW", "block", null, null, null, null);
            EngineRun directWithoutExceptions =
                    directEngineRun(executable, workspace, config, policyDirectory, null, null);
            assertEquals(1, directWithoutExceptions.exitCode());
            JSONObject blockedReport = engineReport(directWithoutExceptions.stdout());
            assertEquals("complete", blockedReport.getJSONObject("analysis").getString("status"));
            assertEquals("blocked", blockedReport.getJSONObject("gate").getString("decision"));
            assertTrue(blockedReport.getJSONArray("findings").size() > 0);

            FreeStyleBuild blocked = j.buildAndAssertStatus(Result.FAILURE, job);
            j.assertLogContains("execution=completed analysis=complete", blocked);
            j.assertLogContains("gateDecision=blocked exitCode=1", blocked);
            assertFalse(blocked.getLog().contains("engineDiagnostic="));
            CloudAttackRunAction blockedAction = blocked.getAction(CloudAttackRunAction.class);
            assertNotNull(blockedAction, "the real engine result is persisted with the build");
            assertEquals("GATE_BLOCKED", blockedAction.getScans().get(0).getStatus());
            assertTrue(blockedAction.getScans().get(0).getFindingCount() > 0);
            assertEquals("real-engine-strict", blockedAction.getScans().get(0).getPolicyName());

            FilePath validExceptions = policyDirectory.child("caj3-valid-exceptions.json");
            validExceptions.write(engineExceptions(blockedReport, Instant.now().plus(90, ChronoUnit.DAYS)), "UTF-8");
            String validDigest = sha256(validExceptions);
            configurePolicy(
                    j,
                    agent,
                    "real-engine-strict",
                    "all",
                    "LOW",
                    "block",
                    null,
                    null,
                    "caj3-valid-exceptions.json",
                    validDigest);
            EngineRun directWithExceptions =
                    directEngineRun(executable, workspace, config, policyDirectory, null, "caj3-valid-exceptions.json");
            assertEquals(0, directWithExceptions.exitCode());
            JSONObject passedReport = engineReport(directWithExceptions.stdout());
            assertEquals("passed", passedReport.getJSONObject("gate").getString("decision"));
            assertTrue(passedReport.getJSONArray("findings").stream()
                    .map(JSONObject.class::cast)
                    .allMatch(finding -> "excepted".equals(finding.optString("gate_outcome"))));

            FreeStyleBuild passed = j.buildAndAssertStatus(Result.SUCCESS, job);
            j.assertLogContains("execution=completed engineVersion=1.1.0 analysis=complete", passed);
            j.assertLogContains("policyMode=all minimumSeverity=LOW", passed);
            j.assertLogContains("gateDecision=passed exitCode=0", passed);

            FilePath expiredExceptions = policyDirectory.child("caj3-expired-exceptions.json");
            expiredExceptions.write(engineExceptions(blockedReport, Instant.parse("2000-01-01T00:00:00Z")), "UTF-8");
            String expiredDigest = sha256(expiredExceptions);
            configurePolicy(
                    j,
                    agent,
                    "real-engine-strict",
                    "all",
                    "LOW",
                    "block",
                    null,
                    null,
                    "caj3-expired-exceptions.json",
                    expiredDigest);
            EngineRun directExpired = directEngineRun(
                    executable, workspace, config, policyDirectory, null, "caj3-expired-exceptions.json");
            assertEquals(2, directExpired.exitCode());
            assertTrue(directExpired.stderr().contains("expired at the evaluation time"));

            FreeStyleBuild expired = j.buildAndAssertStatus(Result.FAILURE, job);
            j.assertLogContains("engineDiagnostic=expired-exception", expired);
            j.assertLogContains("execution=error exitCode=2", expired);
            CloudAttackRunAction expiredAction = expired.getAction(CloudAttackRunAction.class);
            assertNotNull(expiredAction);
            assertEquals("ERROR", expiredAction.getScans().get(0).getStatus());
            assertEquals("expired-exception", expiredAction.getScans().get(0).getDiagnosticCode());
            assertFalse(expiredAction.getScans().get(0).isCompleteAssessment());
            for (Object finding : blockedReport.getJSONArray("findings")) {
                assertFalse(
                        expired.getLog().contains(((JSONObject) finding).getString("finding_id")),
                        "finding identities must not enter Jenkins logs");
            }
            assertFalse(expired.getLog().contains("Approved temporary real-engine regression test exception"));

            configurePolicy(
                    j,
                    agent,
                    "real-engine-strict",
                    "all",
                    "LOW",
                    "block",
                    "caj3-valid-exceptions.json",
                    validDigest,
                    null,
                    null);
            EngineRun directMisboundException =
                    directEngineRun(executable, workspace, config, policyDirectory, "caj3-valid-exceptions.json", null);
            assertEquals(2, directMisboundException.exitCode());
            assertTrue(
                    directMisboundException.stderr().contains("baseline is malformed or contains unsupported fields"));

            FreeStyleBuild misbound = j.buildAndAssertStatus(Result.FAILURE, job);
            j.assertLogContains("engineDiagnostic=invalid-baseline-file", misbound);
            j.assertLogContains("execution=error exitCode=2", misbound);
            assertFalse(misbound.getLog().contains("baseline is malformed"));
        } finally {
            if (config.exists()) {
                config.delete();
            }
        }
    }

    private static EngineRun directEngineRun(
            FilePath executable,
            FilePath workspace,
            FilePath config,
            FilePath policyDirectory,
            String baselineFile,
            String exceptionsFile)
            throws IOException, InterruptedException {
        List<String> arguments = new ArrayList<>(List.of(
                executable.getRemote(),
                "scan",
                "--input",
                "iam-policy.json",
                "--format",
                "json",
                "--config",
                config.getRemote(),
                "--mode",
                "all",
                "--minimum-severity",
                "low",
                "--incomplete-analysis",
                "block",
                "--redact-sensitive=true"));
        if (baselineFile != null) {
            arguments.add("--baseline");
            arguments.add(policyDirectory.child(baselineFile).getRemote());
        }
        if (exceptionsFile != null) {
            arguments.add("--exceptions");
            arguments.add(policyDirectory.child(exceptionsFile).getRemote());
        }
        return workspace.act(new DirectEngineCallable(arguments));
    }

    private static JSONObject engineReport(String json) {
        Object parsed = JSONSerializer.toJSON(json);
        assertTrue(parsed instanceof JSONObject, "The v1.1.0 CLI returned a JSON report.");
        return (JSONObject) parsed;
    }

    private static String engineExceptions(JSONObject report, Instant expiry) {
        JSONArray entries = new JSONArray();
        for (Object value : report.getJSONArray("findings")) {
            JSONObject finding = (JSONObject) value;
            String findingId = finding.optString("finding_id");
            assertFalse(findingId.isBlank(), "v1.1.0 reports a stable finding identity for exception tests.");
            JSONObject exception = new JSONObject();
            exception.element("finding_id", findingId);
            exception.element("reason", "Approved temporary real-engine regression test exception.");
            exception.element(
                    "expires_at", expiry.truncatedTo(ChronoUnit.SECONDS).toString());
            entries.add(exception);
        }
        JSONObject document = new JSONObject();
        document.element("version", 1);
        document.element("exceptions", entries);
        return document.toString() + "\n";
    }

    static DumbSlave createAgent(JenkinsRule j) throws Exception {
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

    static FreeStyleProject createJob(
            JenkinsRule j, DumbSlave agent, TestInputType inputType, String inputPath, Fixture fixture)
            throws Exception {
        return createJob(j, agent, inputType, inputPath, fixture, null);
    }

    static FreeStyleProject createJob(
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

    private static FreeStyleProject parallelJob(
            JenkinsRule j, DumbSlave agent, String installation, String policy, String inputPath) throws Exception {
        FreeStyleProject job = j.createFreeStyleProject();
        job.setAssignedNode(agent);
        CloudAttackBuilder builder = new CloudAttackBuilder(installation, "IAM_JSON", inputPath);
        builder.setPolicyInstallationName(policy);
        job.getBuildersList().add(builder);
        return job;
    }

    private static FreeStyleProject createRealEngineTerraformJob(
            JenkinsRule j, DumbSlave agent, String name, String inputPath) throws Exception {
        FreeStyleProject job = j.createFreeStyleProject(name);
        job.setAssignedNode(agent);
        job.getBuildersList()
                .add(new CloudAttackBuilder("real-engine-terraform-v110", "TERRAFORM_PLAN_JSON", inputPath));
        agent.getWorkspaceFor(job).mkdirs();
        return job;
    }

    private static void copyTestResource(String resourceName, FilePath destination)
            throws IOException, InterruptedException {
        destination.getParent().mkdirs();
        try (InputStream resource = LauncherEngineExecutorTest.class.getResourceAsStream(resourceName)) {
            assertNotNull(resource, "The pinned v1.1.0 fixture is on the test classpath: " + resourceName);
            try (OutputStream target = destination.write()) {
                resource.transferTo(target);
            }
        }
    }

    private static void setReadOnly(FilePath file, boolean readOnly, boolean unix)
            throws IOException, InterruptedException {
        if (unix) {
            file.chmod(readOnly ? 0444 : 0644);
        } else {
            file.act(new SetDosReadOnlyCallable(readOnly));
        }
    }

    private static void awaitFile(FilePath file) throws IOException, InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
        while (!file.exists() && System.nanoTime() < deadline) {
            Thread.sleep(50);
        }
        assertTrue(file.exists(), "Timed out waiting for agent fixture synchronization marker: " + file.getName());
    }

    private static void releaseBarrier(FilePath workspace) throws IOException, InterruptedException {
        workspace.child(".cloudattack-scan-release").write("release", "UTF-8");
    }

    private static void assertScan(FreeStyleBuild build, String status, String policyName, int findingCount) {
        CloudAttackRunAction action = build.getAction(CloudAttackRunAction.class);
        assertNotNull(action, "CloudAttack scan outcome is attached to its build");
        assertEquals(1, action.getScans().size());
        CloudAttackRunAction.ScanRecord scan = action.getScans().get(0);
        assertEquals(status, scan.getStatus());
        assertEquals(policyName, scan.getPolicyName());
        if (findingCount >= 0) {
            assertEquals(findingCount, scan.getFindingCount());
        }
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

    static Fixture installFixture(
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

    static Fixture installFixture(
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
        Fixture fixture = createFixture(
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
                minimumSeverity,
                incompletePolicy);
        configureInstallation(
                j,
                "approved-v1",
                fixture.executable().getRemote(),
                "1.1.0",
                sha256(fixture.executable()),
                timeoutSeconds);
        return fixture;
    }

    private static Fixture createFixture(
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

    static void prepareWorkspace(DumbSlave agent, FreeStyleProject job, Fixture fixture, String inputPath)
            throws Exception {
        FilePath workspace = agent.getWorkspaceFor(job);
        workspace.mkdirs();
        workspace.child(inputPath).write("{}", "UTF-8");
        if (fixture != null && !agent.toComputer().isUnix()) {
            workspace.child(".cloudattack-fixture.properties").write(fixture.properties(), "UTF-8");
        }
    }

    static String runFixtureVersion(FilePath workspace, FilePath executable) throws IOException, InterruptedException {
        return workspace.act(new RunFixtureVersionCallable(executable.getRemote()));
    }

    private static HtmlPage currentPage(WebClient web, HtmlPage previous) {
        return web.getCurrentWindow().getEnclosedPage() instanceof HtmlPage current ? current : previous;
    }

    private static void setInputs(HtmlElement row, String... values) {
        List<HtmlInput> inputs =
                row.getByXPath(".//input").stream().map(HtmlInput.class::cast).toList();
        assertEquals(values.length, inputs.size());
        for (int index = 0; index < values.length; index++) {
            inputs.get(index).setValueAttribute(values[index]);
        }
    }

    private static void assertInputs(HtmlElement row, String... values) {
        List<HtmlInput> inputs =
                row.getByXPath(".//input").stream().map(HtmlInput.class::cast).toList();
        assertEquals(values.length, inputs.size());
        for (int index = 0; index < values.length; index++) {
            assertEquals(values[index], inputs.get(index).getValueAttribute(), "persisted field index " + index);
        }
    }

    private static void setSelected(HtmlElement row, String field, String value) {
        HtmlSelect select = row.getFirstByXPath(".//select[contains(@name, '" + field + "')]");
        assertNotNull(select);
        select.getOptionByValue(value).setSelected(true);
    }

    private static void configureBuilderThroughUi(
            JenkinsRule j, String jobName, String installation, String policy, String inputType, String inputPath)
            throws Exception {
        try (WebClient web = j.createWebClient()) {
            web.getOptions().setJavaScriptEnabled(true);
            HtmlPage page = web.goTo("job/" + jobName + "/configure");
            HtmlElement addBuildStep =
                    page.getFirstByXPath("//*[self::button or self::a][normalize-space(.)='Add build step']");
            assertNotNull(addBuildStep, "job configuration exposes Add build step");
            addBuildStep.click();
            web.waitForBackgroundJavaScript(1000);
            page = currentPage(web, page);

            HtmlElement cloudAttack =
                    page.getFirstByXPath("//*[self::button or self::a][normalize-space(.)='CloudAttack Security']");
            assertNotNull(cloudAttack, "Add build step offers CloudAttack Security");
            cloudAttack.click();
            web.waitForBackgroundJavaScript(1000);
            page = currentPage(web, page);

            setSelected(page, "installationName", installation);
            setSelected(page, "policyInstallationName", policy);
            setSelected(page, "inputType", inputType);
            HtmlInput input = page.getFirstByXPath("//input[contains(@name, 'inputPath')]");
            assertNotNull(input, "CloudAttack input path field renders");
            input.setValueAttribute(inputPath);
            HtmlElement save = page.getFirstByXPath(
                    "//button[@name='Submit' or normalize-space()='Save'] | //input[@name='Submit' or @value='Save']");
            assertNotNull(save, "job configuration has a save control");
            save.click();
        }
    }

    private static void setSelected(HtmlPage page, String field, String value) {
        HtmlSelect select = page.getFirstByXPath("//select[contains(@name, '" + field + "')]");
        assertNotNull(select, "missing job field " + field);
        select.getOptionByValue(value).setSelected(true);
    }

    private static void assertContainsOption(HtmlSelect select, String value) {
        assertTrue(
                select.getOptions().stream().anyMatch(option -> value.equals(option.getValueAttribute())),
                "missing selector option " + value + ": " + select.asXml());
    }

    private static void assertSelected(HtmlPage page, String field, String value) {
        HtmlSelect select = page.getFirstByXPath("//select[contains(@name, '" + field + "')]");
        assertTrue(
                select.getSelectedOptions().stream().anyMatch(option -> value.equals(option.getValueAttribute())),
                "field did not persist: " + field);
    }

    private static void assertSelected(HtmlElement row, String field, String value) {
        HtmlSelect select = row.getFirstByXPath(".//select[contains(@name, '" + field + "')]");
        assertTrue(
                select.getSelectedOptions().stream().anyMatch(option -> value.equals(option.getValueAttribute())),
                "field did not persist: " + field);
    }

    static void configurePolicy(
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
        Jenkins.get()
                .getDescriptorByType(CloudAttackPolicyInstallation.DescriptorImpl.class)
                .save();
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
        descriptor.save();
    }

    static String fixtureScript(
            String version,
            String mode,
            int exitCode,
            String analysis,
            String gateMode,
            String decision,
            int findings,
            String minimumSeverity,
            String incompletePolicy) {
        StringBuilder findingsJson = new StringBuilder("[");
        for (int index = 0; index < findings; index++) {
            if (index > 0) {
                findingsJson.append(',');
            }
            String outcome = "blocked".equals(decision) ? "blocked" : "non_blocking";
            String severity = index == 0 ? "CRITICAL" : "HIGH";
            String title = index == 0
                    ? "Synthetic <script>alert('x')</script> arn:aws:iam::123456789012:role/admin"
                    : "Synthetic secondary finding for filter validation";
            findingsJson
                    .append("{\"id\":\"synthetic-fixture\",\"severity\":\"")
                    .append(severity)
                    .append("\",\"title\":\"")
                    .append(title)
                    .append("\",")
                    .append("\"rule_id\":\"synthetic-fixture\",\"finding_id\":\"synthetic-finding-")
                    .append(index)
                    .append("\",\"identity_status\":\"stable\",\"change_classification\":\"")
                    .append(index == 0 ? "introduced" : "unchanged")
                    .append("\",")
                    .append("\"risk_impact\":\"")
                    .append(index == 0 ? "materially_worsened" : "unchanged")
                    .append("\",\"gate_outcome\":\"")
                    .append(outcome)
                    .append(
                            "\",\"remediation\":\"Rotate password=top-secret-value and review arn:aws:iam::123456789012:role/admin ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.\"}");
        }
        findingsJson.append(']');
        String scanAction = switch (mode) {
            case "error" -> "exit 2";
            case "unexpected" -> "exit 7";
            case "malformed" -> "printf '%s\\n' 'not-json'";
            case "too-large" -> "head -c 16777217 /dev/zero";
            case "sleep-scan" -> ": > .cloudattack-scan-started; exec sleep 30";
            case "barrier-scan" -> """
                    : > .cloudattack-scan-started
                    attempt=0
                    while [ ! -f .cloudattack-scan-release ]; do
                      if [ "$attempt" -ge 600 ]; then exit 14; fi
                      attempt=$((attempt + 1))
                      sleep 0.05
                    done
                    printf '%s\\n' '@REPORT@'
                    """;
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
                        + ",\"critical\":" + (findings == 0 ? 0 : 1) + ",\"high\":"
                        + contradictoryHighCount(mode, findings)
                        + ",\"medium\":0,\"low\":0},\"findings\":" + findingsJson
                        + ",\"analysis\":{\"status\":\"" + analysis + "\"},\"gate\":{\"mode\":\"" + gateMode
                        + "\",\"minimum_severity\":\"" + minimumSeverity.toUpperCase(java.util.Locale.ROOT)
                        + "\",\"incomplete_analysis\":\"" + incompletePolicy + "\",\"decision\":\"" + decision
                        + "\",\"blocked_findings\":" + ("blocked".equals(decision) ? findings : 0)
                        + "},\"compatibility\":{\"engine_version\":\"1.1.0\",\"report_schema\":\"1.2\"},\"privacy\":{\"sensitive_values_redacted\":true}}";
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

    private static int contradictoryHighCount(String mode, int findings) {
        int highCount = Math.max(0, findings - 1);
        return "contradictory".equals(mode) ? highCount + 1 : highCount;
    }

    record Fixture(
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

    enum TestInputType {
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

    private static final class SetDosReadOnlyCallable implements ControllerToAgentFileCallable<Void> {
        @Serial
        private static final long serialVersionUID = 1L;

        private final boolean readOnly;

        SetDosReadOnlyCallable(boolean readOnly) {
            this.readOnly = readOnly;
        }

        @Override
        public Void invoke(File file, VirtualChannel channel) throws IOException {
            Files.setAttribute(file.toPath(), "dos:readonly", readOnly);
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
            Files.createDirectories(destination);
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

    private static final class RunFixtureVersionCallable implements ControllerToAgentFileCallable<String> {
        private static final long serialVersionUID = 1L;
        private final String executable;

        RunFixtureVersionCallable(String executable) {
            this.executable = executable;
        }

        @Override
        public String invoke(File workspace, VirtualChannel channel) throws IOException {
            Process process = new ProcessBuilder(executable, "version")
                    .directory(workspace)
                    .redirectErrorStream(true)
                    .start();
            try {
                if (!process.waitFor(10, TimeUnit.SECONDS)) {
                    process.destroyForcibly();
                    return "timed-out";
                }
            } catch (InterruptedException e) {
                process.destroyForcibly();
                Thread.currentThread().interrupt();
                throw new IOException("Interrupted while probing the synthetic scanner fixture.", e);
            }
            String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            return "exit=" + process.exitValue() + " output="
                    + output.replaceAll("[\\r\\n]+", " ").trim();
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

    private static final class DirectEngineCallable implements ControllerToAgentFileCallable<EngineRun> {
        @Serial
        private static final long serialVersionUID = 1L;

        private final List<String> arguments;

        DirectEngineCallable(List<String> arguments) {
            this.arguments = List.copyOf(arguments);
        }

        @Override
        public EngineRun invoke(File workspace, VirtualChannel channel) throws IOException {
            File stdout = File.createTempFile("cloudattack-direct-", ".stdout", workspace);
            File stderr = File.createTempFile("cloudattack-direct-", ".stderr", workspace);
            try {
                Process process = new ProcessBuilder(arguments)
                        .directory(workspace)
                        .redirectOutput(stdout)
                        .redirectError(stderr)
                        .start();
                try {
                    if (!process.waitFor(60, TimeUnit.SECONDS)) {
                        process.destroyForcibly();
                        process.waitFor();
                        throw new IOException("Direct engine regression command timed out.");
                    }
                } catch (InterruptedException e) {
                    process.destroyForcibly();
                    Thread.currentThread().interrupt();
                    throw new IOException("Direct engine regression command was interrupted.", e);
                }
                return new EngineRun(
                        process.exitValue(),
                        Files.readString(stdout.toPath(), StandardCharsets.UTF_8),
                        Files.readString(stderr.toPath(), StandardCharsets.UTF_8));
            } finally {
                Files.deleteIfExists(stdout.toPath());
                Files.deleteIfExists(stderr.toPath());
            }
        }
    }

    private record EngineRun(int exitCode, String stdout, String stderr) implements Serializable {
        @Serial
        private static final long serialVersionUID = 1L;
    }
}
