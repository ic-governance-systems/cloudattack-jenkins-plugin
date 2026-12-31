package io.jenkins.plugins.cloudattack;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import hudson.model.FreeStyleBuild;
import hudson.model.FreeStyleProject;
import hudson.security.FullControlOnceLoggedInAuthorizationStrategy;
import hudson.security.HudsonPrivateSecurityRealm;
import hudson.slaves.DumbSlave;
import java.net.URL;
import jenkins.model.Jenkins;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import net.sf.json.JSONSerializer;
import org.htmlunit.Page;
import org.htmlunit.html.HtmlAnchor;
import org.htmlunit.html.HtmlPage;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

@WithJenkins
class CloudAttackReportingHarnessTest {
    @Test
    void buildReportRendersFiltersExportsAndSurvivesControllerRestart(JenkinsRule j) throws Throwable {
        DumbSlave agent = LauncherEngineExecutorTest.createAgent(j);
        LauncherEngineExecutorTest.Fixture fixture = LauncherEngineExecutorTest.installFixture(
                j, agent, "1.1.0", "valid", 0, "complete", "report-only", "passed", 2, 120);
        FreeStyleProject job = j.createFreeStyleProject("caj4-report-ui");
        job.setAssignedNode(agent);
        job.getBuildersList().add(new CloudAttackBuilder("approved-v1", "IAM_JSON", "iam.json"));
        job.getBuildersList().add(new CloudAttackBuilder("approved-v1", "IAM_JSON", "iam.json"));
        LauncherEngineExecutorTest.prepareWorkspace(agent, job, fixture, "iam.json");
        if (!agent.toComputer().isUnix()) {
            String fixtureVersion =
                    LauncherEngineExecutorTest.runFixtureVersion(agent.getWorkspaceFor(job), fixture.executable());
            assertTrue(fixtureVersion.startsWith("exit=0"), fixtureVersion);
        }
        FreeStyleBuild build = j.buildAndAssertSuccess(job);
        assertEquals(2, build.getAction(CloudAttackRunAction.class).getScans().size());

        try (JenkinsRule.WebClient web = j.createWebClient()) {
            HtmlPage buildHome = web.goTo("job/" + job.getName() + "/1/");
            HtmlAnchor dashboardLink = buildHome.getAnchorByText("CloudAttack Security");
            assertNotNull(dashboardLink, "the Jenkins build sidebar links to the CloudAttack report");
            assertTrue(dashboardLink.getHrefAttribute().contains("/cloudattack"));
            HtmlPage projectHome = web.goTo("job/" + job.getName() + "/");
            HtmlAnchor projectDashboardLink = projectHome.getAnchorByText("CloudAttack Security");
            assertNotNull(projectDashboardLink, "the Jenkins job sidebar links to the project security page");
            assertTrue(projectDashboardLink.getHrefAttribute().contains("cloudattack-security"));

            Page response = web.getPage(new URL(j.getURL(), "job/" + job.getName() + "/1/cloudattack/"));
            assertEquals(
                    200,
                    response.getWebResponse().getStatusCode(),
                    "build report response: " + response.getWebResponse().getContentAsString());
            assertTrue(response instanceof HtmlPage, "build report should render HTML");
            HtmlPage page = (HtmlPage) response;
            assertTrue(utf8Html(response), "build report response must declare UTF-8");
            assertTrue(page.asXml().contains("<html"), "build report uses the Jenkins page layout");
            assertTrue(page.asXml().contains("id=\"main-panel\""), "build report is a native run subpage");
            assertTrue(page.asNormalizedText().contains("CloudAttack Security"));
            assertTrue(page.asNormalizedText().contains("Analysis complete"));
            assertTrue(page.asNormalizedText().contains("Download redacted JSON"));
            assertTrue(page.asNormalizedText().contains("Download SARIF 2.1.0"));

            response = web.getPage(
                    new URL(j.getURL(), "job/" + job.getName() + "/1/cloudattack/?scan=0&severity=CRITICAL&q=alert"));
            assertEquals(
                    200,
                    response.getWebResponse().getStatusCode(),
                    "filtered build report response: "
                            + response.getWebResponse().getContentAsString());
            assertTrue(response instanceof HtmlPage, "filtered build report should render HTML");
            page = (HtmlPage) response;
            String html = page.asXml();
            assertTrue(utf8Html(response), "filtered build report response must declare UTF-8");
            assertFalse(page.asNormalizedText().contains("\u00e2\u20ac\u201d"), "the page must not display mojibake");
            assertTrue(page.asNormalizedText().contains("Critical: 1, High: 1, Medium: 0, Low: 0"));
            assertTrue(page.asNormalizedText().contains("Synthetic"));
            assertFalse(
                    page.asNormalizedText().contains("Synthetic secondary finding"),
                    "severity and text filters narrow the result list");
            assertFalse(html.contains("<script>alert('x')</script>"), "Jelly must escape untrusted finding text");
            assertTrue(html.contains("&lt;script&gt;"), "the untrusted title is present only as escaped text");
            assertTrue(html.contains("class=\"jenkins-select\""), "the severity filter uses Jenkins select styling");
            assertTrue(
                    html.contains("class=\"jenkins-select__input\""),
                    "the severity filter uses the Jenkins select input class");
            assertTrue(html.contains("class=\"jenkins-input\""), "the finding search uses Jenkins input styling");
            assertFalse(html.contains("123456789012"), "account identifiers are redacted before rendering");
        }

        try (JenkinsRule.WebClient web = j.createWebClient()) {
            URL jsonUrl = new URL(j.getURL(), "job/" + job.getName() + "/1/cloudattack/json");
            Page jsonPage = web.getPage(jsonUrl);
            assertEquals(200, jsonPage.getWebResponse().getStatusCode());
            assertTrue(jsonPage.getWebResponse().getContentType().startsWith("application/json"));
            String json = jsonPage.getWebResponse().getContentAsString();
            assertTrue(json.contains("cloudattack-jenkins-report/v1"));
            assertTrue(json.contains("Rotate password=[REDACTED]"));
            assertFalse(json.contains("top-secret-value"));
            assertFalse(json.contains("ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
            assertFalse(json.contains("arn:aws:iam::123456789012"));
            assertFalse(json.contains("terraform.tfstate"));

            URL sarifUrl = new URL(j.getURL(), "job/" + job.getName() + "/1/cloudattack/sarif");
            Page sarifPage = web.getPage(sarifUrl);
            assertEquals(200, sarifPage.getWebResponse().getStatusCode());
            assertTrue(sarifPage.getWebResponse().getContentType().startsWith("application/sarif+json"));
            String sarifText = sarifPage.getWebResponse().getContentAsString();
            JSONObject sarif = (JSONObject) JSONSerializer.toJSON(sarifText);
            assertEquals("2.1.0", sarif.getString("version"));
            JSONArray runs = sarif.getJSONArray("runs");
            assertEquals(2, runs.size(), "each scan in the build has a distinct SARIF run");
            JSONObject firstRun = runs.getJSONObject(0);
            assertTrue(firstRun.getJSONArray("results").size() > 0);
            assertFalse(firstRun.getJSONArray("results").getJSONObject(0).containsKey("locations"));
            assertFalse(sarifText.contains("123456789012"));
        }

        j.restart();
        FreeStyleProject restartedJob = Jenkins.get().getItemByFullName("caj4-report-ui", FreeStyleProject.class);
        assertNotNull(restartedJob);
        FreeStyleBuild restartedBuild = restartedJob.getBuildByNumber(1);
        CloudAttackRunAction action = restartedBuild.getAction(CloudAttackRunAction.class);
        assertNotNull(action, "the report action reloads from Jenkins build storage after restart");
        assertEquals(2, action.getScans().size(), "multiple reports remain separate after restart");
        assertEquals("COMPLETE", action.getScans().get(1).getStatus());

        FreeStyleBuild secondAssessment = j.buildAndAssertSuccess(restartedJob);
        assertEquals(
                2,
                secondAssessment
                        .getAction(CloudAttackRunAction.class)
                        .getScans()
                        .size());
        restartedJob.getBuildersList().clear();
        restartedJob.save();
        FreeStyleBuild noScanBuild = j.buildAndAssertSuccess(restartedJob);
        assertEquals(3, noScanBuild.getNumber());
        try (JenkinsRule.WebClient web = j.createWebClient()) {
            HtmlPage projectPage = htmlPage(
                    j,
                    web,
                    "job/" + restartedJob.getName() + "/cloudattack-security/",
                    "project dashboard after restart");
            String projectText = projectPage.asNormalizedText();
            assertTrue(projectText.contains("No CloudAttack report available"));
            assertTrue(projectText.contains("Findings — Critical: 1, High: 1, Medium: 0, Low: 0"));
            assertFalse(projectText.contains("\u00e2\u20ac\u201d"), "project text must be decoded as UTF-8");
            assertTrue(projectText.contains("Latest valid security assessment"));
            assertTrue(projectText.contains("Build 2 has the most recent complete assessment"));
            assertTrue(projectText.contains("Failed, incomplete and missing scans"));
            assertTrue(projectText.contains("Build-to-build findings trend"));
            assertTrue(projectText.contains("Recent security regressions"));
            assertTrue(projectText.contains("introduced"));
        }

        HudsonPrivateSecurityRealm realm = new HudsonPrivateSecurityRealm(false);
        realm.createAccount("report-reader", "test-password");
        j.jenkins.setSecurityRealm(realm);
        FullControlOnceLoggedInAuthorizationStrategy authorization = new FullControlOnceLoggedInAuthorizationStrategy();
        authorization.setAllowAnonymousRead(false);
        j.jenkins.setAuthorizationStrategy(authorization);

        try (JenkinsRule.WebClient anonymous = j.createWebClient()) {
            anonymous.getOptions().setThrowExceptionOnFailingStatusCode(false);
            assertNoReportContent(anonymous.goTo("job/" + restartedJob.getName() + "/1/cloudattack/"));
            assertNoReportContent(anonymous.goTo("job/" + restartedJob.getName() + "/1/cloudattack/json"));
            assertNoReportContent(anonymous.goTo("job/" + restartedJob.getName() + "/1/cloudattack/sarif"));
            assertNoReportContent(anonymous.goTo("job/" + restartedJob.getName() + "/cloudattack-security/"));
        }

        try (JenkinsRule.WebClient reader = j.createWebClient()) {
            reader.login("report-reader", "test-password");
            HtmlPage page =
                    htmlPage(j, reader, "job/" + restartedJob.getName() + "/1/cloudattack/", "authorized build report");
            assertTrue(page.asNormalizedText().contains("Synthetic"));
        }

        restartedBuild.delete();
        assertNull(restartedJob.getBuildByNumber(1), "deleting the Jenkins build deletes its report with it");
    }

    @Test
    void actualPagesDistinguishZeroFindingsBlockedIncompleteAndScannerErrors(JenkinsRule j) throws Exception {
        DumbSlave agent = LauncherEngineExecutorTest.createAgent(j);

        LauncherEngineExecutorTest.Fixture zeroFixture = LauncherEngineExecutorTest.installFixture(
                j, agent, "1.1.0", "valid", 0, "complete", "report-only", "passed", 0, 120);
        FreeStyleProject zeroJob = createJob(j, agent, "caj4-zero", zeroFixture, null);
        FreeStyleBuild zeroBuild = j.buildAndAssertSuccess(zeroJob);
        assertEquals(
                0,
                zeroBuild
                        .getAction(CloudAttackRunAction.class)
                        .getScans()
                        .get(0)
                        .getFindingCount());

        LauncherEngineExecutorTest.Fixture blockedFixture = LauncherEngineExecutorTest.installFixture(
                j, agent, "1.1.0", "valid", 1, "complete", "all", "blocked", 1, 120);
        LauncherEngineExecutorTest.configurePolicy(
                j, agent, "caj4-strict", "all", "HIGH", "block", null, null, null, null);
        FreeStyleProject blockedJob = createJob(j, agent, "caj4-blocked", blockedFixture, "caj4-strict");
        FreeStyleBuild blockedBuild = j.buildAndAssertStatus(hudson.model.Result.FAILURE, blockedJob);
        assertTrue(
                blockedBuild
                        .getLog()
                        .contains(
                                "assessment=complete report=persisted gateDecision=blocked scanRecord=persisted Jenkins build outcome=FAILURE"));
        assertFalse(blockedBuild.getLog().contains("no successful security scan was recorded"));
        assertEquals(
                "GATE_BLOCKED",
                blockedBuild
                        .getAction(CloudAttackRunAction.class)
                        .getScans()
                        .get(0)
                        .getStatus());

        LauncherEngineExecutorTest.Fixture incompleteFixture = LauncherEngineExecutorTest.installFixture(
                j, agent, "1.1.0", "valid", 1, "incomplete", "report-only", "blocked", 1, 120);
        FreeStyleProject incompleteJob = createJob(j, agent, "caj4-incomplete", incompleteFixture, null);
        FreeStyleBuild incompleteBuild = j.buildAndAssertStatus(hudson.model.Result.FAILURE, incompleteJob);
        assertEquals(
                "INCOMPLETE",
                incompleteBuild
                        .getAction(CloudAttackRunAction.class)
                        .getScans()
                        .get(0)
                        .getStatus());

        LauncherEngineExecutorTest.Fixture errorFixture = LauncherEngineExecutorTest.installFixture(
                j, agent, "1.1.0", "error", 2, "complete", "report-only", "passed", 0, 120);
        FreeStyleProject errorJob = createJob(j, agent, "caj4-error", errorFixture, null);
        FreeStyleBuild errorBuild = j.buildAndAssertStatus(hudson.model.Result.FAILURE, errorJob);
        assertEquals(
                "ERROR",
                errorBuild
                        .getAction(CloudAttackRunAction.class)
                        .getScans()
                        .get(0)
                        .getStatus());

        LauncherEngineExecutorTest.Fixture manyFixture = LauncherEngineExecutorTest.installFixture(
                j, agent, "1.1.0", "valid", 0, "complete", "report-only", "passed", 101, 120);
        FreeStyleProject manyJob = createJob(j, agent, "caj4-pagination", manyFixture, null);
        FreeStyleBuild manyBuild = j.buildAndAssertSuccess(manyJob);
        CloudAttackRunAction.ScanRecord manyScan =
                manyBuild.getAction(CloudAttackRunAction.class).getScans().get(0);
        assertEquals(101, manyScan.getFindingCount());
        assertEquals(100, manyScan.getFindings().size());
        assertEquals(1, manyScan.getOmittedFindingCount());

        try (JenkinsRule.WebClient web = j.createWebClient()) {
            HtmlPage zeroPage =
                    htmlPage(j, web, "job/" + zeroJob.getName() + "/1/cloudattack/", "zero-finding build report");
            assertTrue(zeroPage.asNormalizedText().contains("Complete analysis found no security findings."));

            HtmlPage blockedPage =
                    htmlPage(j, web, "job/" + blockedJob.getName() + "/1/cloudattack/", "blocked build report");
            assertTrue(blockedPage.asNormalizedText().contains("Security gate blocked"));
            assertTrue(blockedPage.asNormalizedText().contains("Security overview"));

            HtmlPage incompletePage =
                    htmlPage(j, web, "job/" + incompleteJob.getName() + "/1/cloudattack/", "incomplete build report");
            assertTrue(incompletePage.asNormalizedText().contains("Analysis incomplete"));
            assertTrue(
                    incompletePage.asNormalizedText().contains("This record is not a complete security assessment."));

            HtmlPage errorPage =
                    htmlPage(j, web, "job/" + errorJob.getName() + "/1/cloudattack/", "scanner error build report");
            assertTrue(errorPage.asNormalizedText().contains("Scanner or configuration error"));
            assertTrue(errorPage.asNormalizedText().contains("Sanitized diagnostic:"));
            assertFalse(errorPage.asNormalizedText().contains("FIXTURE_RAW_STDERR_SHOULD_NOT_APPEAR"));

            HtmlPage manyPage = htmlPage(j, web, "job/" + manyJob.getName() + "/1/cloudattack/", "paged build report");
            assertTrue(manyPage.asNormalizedText().contains("1 findings are not included"));
            assertTrue(manyPage.asNormalizedText().contains("Page 1 of 4"));
            for (int pageNumber = 2; pageNumber <= 4; pageNumber++) {
                HtmlAnchor next = manyPage.getFirstByXPath("//a[@rel='next']");
                assertNotNull(next, "a next-page control is rendered for page " + (pageNumber - 1));
                manyPage = next.click();
                assertTrue(manyPage.asNormalizedText().contains("Page " + pageNumber + " of 4"));
            }
            assertNull(manyPage.getFirstByXPath("//a[@rel='next']"), "the last page has no next control");
            assertNotNull(manyPage.getFirstByXPath("//a[@rel='prev']"), "the last page has a previous control");
        }
    }

    private static FreeStyleProject createJob(
            JenkinsRule j, DumbSlave agent, String name, LauncherEngineExecutorTest.Fixture fixture, String policyName)
            throws Exception {
        FreeStyleProject job = j.createFreeStyleProject(name);
        job.setAssignedNode(agent);
        CloudAttackBuilder builder = new CloudAttackBuilder("approved-v1", "IAM_JSON", "iam.json");
        if (policyName != null) {
            builder.setPolicyInstallationName(policyName);
        }
        job.getBuildersList().add(builder);
        LauncherEngineExecutorTest.prepareWorkspace(agent, job, fixture, "iam.json");
        return job;
    }

    private static HtmlPage htmlPage(JenkinsRule j, JenkinsRule.WebClient web, String relativeUrl, String label)
            throws Exception {
        Page response = web.getPage(new URL(j.getURL(), relativeUrl));
        assertEquals(
                200,
                response.getWebResponse().getStatusCode(),
                label + " returned: " + response.getWebResponse().getContentAsString());
        assertTrue(response instanceof HtmlPage, label + " must render HTML");
        HtmlPage page = (HtmlPage) response;
        assertTrue(utf8Html(response), label + " must return an explicitly UTF-8 HTML response");
        assertTrue(page.asXml().contains("<html"), label + " must use the native Jenkins page layout");
        assertTrue(page.asXml().contains("<body"), label + " must render the Jenkins document body");
        assertTrue(page.asXml().contains("id=\"main-panel\""), label + " must render in the Jenkins main panel");
        return page;
    }

    private static boolean utf8Html(Page response) {
        String contentType = response.getWebResponse().getResponseHeaderValue("Content-Type");
        return response.getWebResponse().getContentType().equalsIgnoreCase("text/html")
                && contentType != null
                && contentType.toLowerCase().contains("charset=utf-8");
    }

    @Test
    void projectHistoryIsBoundedToThirtyBuilds(JenkinsRule j) throws Exception {
        FreeStyleProject job = j.createFreeStyleProject("caj4-bounded-history");
        for (int index = 0; index < CloudAttackProjectAction.MAX_RECENT_BUILDS + 1; index++) {
            j.buildAndAssertSuccess(job);
        }

        try (JenkinsRule.WebClient web = j.createWebClient()) {
            Page response = web.getPage(new URL(j.getURL(), "job/" + job.getName() + "/cloudattack-security/"));
            assertEquals(
                    200,
                    response.getWebResponse().getStatusCode(),
                    "project dashboard response: " + response.getWebResponse().getContentAsString());
            assertTrue(response instanceof HtmlPage, "project dashboard should render HTML");
            HtmlPage page = (HtmlPage) response;
            assertTrue(page.asNormalizedText().contains("Showing the newest 30 builds"));
            assertTrue(page.asNormalizedText().contains("No CloudAttack report available"));
            CloudAttackProjectAction action = new CloudAttackProjectAction(job);
            CloudAttackProjectAction.Dashboard dashboard = action.getDashboard();
            assertEquals(
                    CloudAttackProjectAction.MAX_RECENT_BUILDS,
                    dashboard.getEntries().size());
            assertTrue(dashboard.isHistoryTruncated());
        }
    }

    private static void assertNoReportContent(Page page) {
        String body = page.getWebResponse().getContentAsString();
        assertFalse(body.contains("top-secret-value"));
        assertFalse(body.contains("Synthetic <script>alert('x')</script>"));
    }
}
