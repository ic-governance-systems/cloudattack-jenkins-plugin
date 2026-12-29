package io.jenkins.plugins.cloudattack;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import hudson.FilePath;
import hudson.model.FreeStyleProject;
import hudson.model.Node;
import hudson.model.TaskListener;
import hudson.security.ACL;
import hudson.security.ACLContext;
import hudson.security.FullControlOnceLoggedInAuthorizationStrategy;
import hudson.tools.InstallSourceProperty;
import hudson.tools.ToolInstallation;
import hudson.tools.ToolInstaller;
import java.io.IOException;
import java.util.List;
import jenkins.model.Jenkins;
import org.htmlunit.FailingHttpStatusCodeException;
import org.htmlunit.html.HtmlElement;
import org.htmlunit.html.HtmlInput;
import org.htmlunit.html.HtmlPage;
import org.htmlunit.html.HtmlSelect;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;

@WithJenkins
class CloudAttackPolicyConfigurationUiTest {
    private static final String DIGEST = "a".repeat(64);

    @Test
    void globalToolsPageAddsPolicyAndJobCanSelectSavedPolicy(JenkinsRule j) throws Throwable {
        try (var web = j.createWebClient()) {
            web.getOptions().setJavaScriptEnabled(true);
            HtmlPage page = web.goTo("configureTools/");
            HtmlElement add = page.getFirstByXPath(
                    "//*[self::button or self::a or self::input][contains(., 'Add CloudAttack Security Policy') or @value='Add CloudAttack Security Policy']");
            assertNotNull(add, "global Tools page exposes the administrator policy installation control");
            add.click();
            web.waitForBackgroundJavaScript(3000);
            page = currentPage(web, page);

            HtmlElement row = policyRow(page);
            assertNotNull(row, "Add control creates a policy installation row");
            assertFalse(row.asNormalizedText().contains("Install automatically"));
            for (String label : List.of(
                    "Policy name",
                    "Trusted policy directory on agents",
                    "Gate mode",
                    "Minimum severity",
                    "Incomplete analysis",
                    "Baseline JSON file name (optional)",
                    "Expected baseline SHA-256",
                    "Exception JSON file name (optional)",
                    "Expected exception SHA-256")) {
                assertTrue(row.asNormalizedText().contains(label), "missing global policy field: " + label);
            }
            setPolicyInputs(
                    row, "production", "/opt/cloudattack/policies", "baseline.json", DIGEST, "exceptions.json", DIGEST);
            setSelect(row, "mode", "new-or-changed");
            setSelect(row, "minimumSeverity", "CRITICAL");
            setSelect(row, "incompleteAnalysis", "block");

            HtmlElement save = page.getFirstByXPath(
                    "//button[@name='Submit' or normalize-space()='Save'] | //input[@name='Submit' or @value='Save']");
            assertNotNull(save, "global policy configuration has a save control");
            save.click();

            CloudAttackPolicyInstallation saved = j.jenkins
                    .getDescriptorByType(CloudAttackPolicyInstallation.DescriptorImpl.class)
                    .findInstallation("production");
            assertNotNull(saved, "policy submitted through global Tools UI is saved");
            assertEquals("/opt/cloudattack/policies", saved.getHome());
            assertEquals("new-or-changed", saved.getMode());
            assertEquals("CRITICAL", saved.getMinimumSeverity());
            assertEquals("block", saved.getIncompleteAnalysis());
            assertEquals("baseline.json", saved.getBaselineFile());
            assertEquals(DIGEST, saved.getBaselineSha256());
            assertEquals("exceptions.json", saved.getExceptionsFile());
            assertEquals(DIGEST, saved.getExceptionsSha256());

            page = web.goTo("configureTools/");
            row = policyRow(page);
            assertNotNull(row, "saved policy row survives a reload of the real global Tools page");
            assertPolicyInputs(
                    row, "production", "/opt/cloudattack/policies", "baseline.json", DIGEST, "exceptions.json", DIGEST);
            assertSelected(row, "mode", "new-or-changed");
            assertSelected(row, "minimumSeverity", "CRITICAL");
            assertSelected(row, "incompleteAnalysis", "block");

            FreeStyleProject job = j.createFreeStyleProject("policy-picker");
            job.getBuildersList().add(new CloudAttackBuilder("", "IAM_JSON", "plans/input.json"));
            HtmlPage jobPage = web.goTo("job/policy-picker/configure");
            HtmlSelect picker = jobPage.getFirstByXPath("//select[contains(@name, 'policyInstallationName')]");
            assertNotNull(picker, "job configuration shows the administrator policy selector");
            assertTrue(
                    picker.getOptions().stream().anyMatch(option -> "production".equals(option.getValueAttribute())));
            picker.getOptionByValue("production").setSelected(true);
            HtmlElement saveJob = jobPage.getFirstByXPath(
                    "//button[@name='Submit' or normalize-space()='Save'] | //input[@name='Submit' or @value='Save']");
            assertNotNull(saveJob);
            saveJob.click();
            assertEquals(
                    "production",
                    job.getBuildersList().get(CloudAttackBuilder.class).getPolicyInstallationName());
        }

        j.restart();
        CloudAttackPolicyInstallation restartedPolicy = Jenkins.get()
                .getDescriptorByType(CloudAttackPolicyInstallation.DescriptorImpl.class)
                .findInstallation("production");
        assertNotNull(restartedPolicy, "global policy installation survives a controller restart");
        assertEquals("/opt/cloudattack/policies", restartedPolicy.getHome());
        assertEquals("new-or-changed", restartedPolicy.getMode());
        assertEquals("CRITICAL", restartedPolicy.getMinimumSeverity());
        assertEquals("block", restartedPolicy.getIncompleteAnalysis());
        assertEquals("baseline.json", restartedPolicy.getBaselineFile());
        assertEquals(DIGEST, restartedPolicy.getBaselineSha256());
        assertEquals("exceptions.json", restartedPolicy.getExceptionsFile());
        assertEquals(DIGEST, restartedPolicy.getExceptionsSha256());
        FreeStyleProject restartedJob = Jenkins.get().getItemByFullName("policy-picker", FreeStyleProject.class);
        assertNotNull(restartedJob, "job policy selection survives a controller restart");
        assertEquals(
                "production",
                restartedJob.getBuildersList().get(CloudAttackBuilder.class).getPolicyInstallationName());
    }

    @Test
    void invalidPolicyIsRejectedAndAutomaticInstallersCannotRun(JenkinsRule j) throws Exception {
        try (var web = j.createWebClient()) {
            web.getOptions().setJavaScriptEnabled(true);
            HtmlPage page = web.goTo("configureTools/");
            HtmlElement add = page.getFirstByXPath(
                    "//*[self::button or self::a or self::input][contains(., 'Add CloudAttack Security Policy') or @value='Add CloudAttack Security Policy']");
            assertNotNull(add);
            add.click();
            web.waitForBackgroundJavaScript(3000);
            page = currentPage(web, page);
            HtmlElement row = policyRow(page);
            assertNotNull(row);
            setPolicyInputs(row, "invalid-policy", "/opt/cloudattack/policies", "../baseline.json", DIGEST, "", "");
            setSelect(row, "mode", "report-only");
            setSelect(row, "minimumSeverity", "HIGH");
            setSelect(row, "incompleteAnalysis", "block");
            HtmlElement save = page.getFirstByXPath(
                    "//button[@name='Submit' or normalize-space()='Save'] | //input[@name='Submit' or @value='Save']");
            assertNotNull(save);
            assertThrows(FailingHttpStatusCodeException.class, save::click);
            assertNull(
                    j.jenkins
                            .getDescriptorByType(CloudAttackPolicyInstallation.DescriptorImpl.class)
                            .findInstallation("invalid-policy"),
                    "server rejects a file path that escapes its trusted policy directory");
        }

        CloudAttackPolicyInstallation.DescriptorImpl descriptor =
                j.jenkins.getDescriptorByType(CloudAttackPolicyInstallation.DescriptorImpl.class);
        assertEquals(0, descriptor.getDefaultInstallers().size());
        assertEquals(0, descriptor.getPropertyDescriptors().size());

        CloudAttackPolicyInstallation policy = new CloudAttackPolicyInstallation(
                "manual-only", "/opt/cloudattack/policies", "report-only", "HIGH", "block", null, null, null, null);
        policy.getProperties().add(new InstallSourceProperty(List.of(new TestInstaller())));
        assertTrue(policy.hasAutomaticInstallers());
        assertThrows(IllegalStateException.class, () -> policy.forNode(j.jenkins, TaskListener.NULL));
        policy.getProperties().clear();
        assertFalse(policy.hasAutomaticInstallers());
    }

    @Test
    void policyToolOptionsRequireAdministratorPermission(JenkinsRule j) {
        CloudAttackPolicyInstallation.DescriptorImpl descriptor =
                j.jenkins.getDescriptorByType(CloudAttackPolicyInstallation.DescriptorImpl.class);
        assertFalse(descriptor.doFillModeItems().isEmpty(), "an administrator receives policy mode choices");
        assertFalse(
                descriptor.doFillMinimumSeverityItems().isEmpty(), "an administrator receives policy severity choices");
        assertFalse(
                descriptor.doFillIncompleteAnalysisItems().isEmpty(),
                "an administrator receives incomplete-analysis choices");
        assertEquals(hudson.util.FormValidation.Kind.OK, descriptor.doCheckMode("all").kind);
        j.jenkins.setAuthorizationStrategy(new FullControlOnceLoggedInAuthorizationStrategy());

        try (ACLContext ignored = ACL.as2(new AnonymousAuthenticationToken(
                "policy-test", "anonymous", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")))) {
            assertTrue(descriptor.doFillModeItems().isEmpty(), "unauthorized callers receive no policy values");
            assertTrue(descriptor.doFillMinimumSeverityItems().isEmpty());
            assertTrue(descriptor.doFillIncompleteAnalysisItems().isEmpty());
            assertThrows(AccessDeniedException.class, () -> descriptor.doCheckMode("all"));
            assertThrows(AccessDeniedException.class, () -> descriptor.doCheckExceptionsSha256("a".repeat(64)));
            assertThrows(AccessDeniedException.class, () -> descriptor.doCheckHome(new java.io.File("/opt/policies")));
        }
    }

    private static HtmlPage currentPage(org.htmlunit.WebClient web, HtmlPage previous) {
        return web.getCurrentWindow().getEnclosedPage() instanceof HtmlPage current ? current : previous;
    }

    private static HtmlElement policyRow(HtmlPage page) {
        return page.getFirstByXPath(
                "//div[contains(@class,'repeated-chunk')][.//div[contains(@class,'jenkins-form-label') and normalize-space(.)='Policy name']]");
    }

    private static void setPolicyInputs(HtmlElement row, String... values) {
        List<HtmlInput> inputs = row.getByXPath(".//input[@type='text']").stream()
                .map(HtmlInput.class::cast)
                .toList();
        assertEquals(values.length, inputs.size(), "policy form renders all six text inputs");
        for (int i = 0; i < values.length; i++) {
            inputs.get(i).setValueAttribute(values[i]);
        }
    }

    private static void assertPolicyInputs(HtmlElement row, String... values) {
        List<HtmlInput> inputs = row.getByXPath(".//input[@type='text']").stream()
                .map(HtmlInput.class::cast)
                .toList();
        assertEquals(values.length, inputs.size());
        for (int i = 0; i < values.length; i++) {
            assertEquals(values[i], inputs.get(i).getValueAttribute());
        }
    }

    private static void setSelect(HtmlElement row, String field, String value) {
        HtmlSelect select = row.getFirstByXPath(".//select[contains(@name, '" + field + "')]");
        assertNotNull(select, "policy select exists: " + field);
        assertTrue(
                select.getOptions().stream().anyMatch(option -> value.equals(option.getValueAttribute())),
                "policy option exists: " + field + "=" + value + "\n" + select.asXml());
        select.getOptionByValue(value).setSelected(true);
    }

    private static void assertSelected(HtmlElement row, String field, String value) {
        HtmlSelect select = row.getFirstByXPath(".//select[contains(@name, '" + field + "')]");
        assertNotNull(select);
        assertEquals(value, select.getSelectedOptions().get(0).getValueAttribute());
    }

    private static final class TestInstaller extends ToolInstaller {
        TestInstaller() {
            super("");
        }

        @Override
        public FilePath performInstallation(ToolInstallation tool, Node node, TaskListener log)
                throws IOException, InterruptedException {
            throw new AssertionError("Automatic policy installer must never execute through CloudAttack.");
        }
    }
}
