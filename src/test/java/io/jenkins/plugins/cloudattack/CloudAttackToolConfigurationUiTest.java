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

@WithJenkins
class CloudAttackToolConfigurationUiTest {
    @Test
    void globalToolsPageAddsSavesAndReloadsInstallationAndJobCanSelectIt(JenkinsRule j) throws Throwable {
        try (var web = j.createWebClient()) {
            web.getOptions().setJavaScriptEnabled(true);
            HtmlPage page = web.goTo("configureTools/");

            assertTrue(
                    page.asNormalizedText().contains("CloudAttack Community CLI"),
                    page.getUrl() + "\n" + page.asNormalizedText());
            HtmlElement add = page.getFirstByXPath(
                    "//*[self::button or self::a or self::input][contains(., 'Add CloudAttack Community CLI') or @value='Add CloudAttack Community CLI']");
            assertNotNull(add, "repeatable installation add control is present");
            add.click();
            page = web.getCurrentWindow().getEnclosedPage() instanceof HtmlPage current ? current : page;
            assertFieldRendered(page, "Installation name");
            assertFieldRendered(page, "Approved executable path on agents");
            assertFieldRendered(page, "Expected engine version");
            assertFieldRendered(page, "Expected executable SHA-256");
            assertFieldRendered(page, "Execution timeout (seconds)");
            HtmlElement installationRow = page.getFirstByXPath(
                    "//div[contains(@class,'repeated-chunk')][.//div[contains(@class,'jenkins-form-label') and normalize-space(.)='Installation name']]");
            assertNotNull(installationRow, "CloudAttack installation row is present");
            setInstallationValues(
                    installationRow, "ui-approved-v1", "/opt/cloudattack", "1.1.0", "a".repeat(64), "120");
            assertFalse(installationRow.asNormalizedText().contains("Install automatically"));
            HtmlElement save = page.getFirstByXPath(
                    "//button[@name='Submit' or normalize-space()='Save'] | //input[@name='Submit' or @value='Save']");
            assertNotNull(save, "global configuration save control is present");
            save.click();

            CloudAttackToolInstallation installed = j.jenkins
                    .getDescriptorByType(CloudAttackToolInstallation.DescriptorImpl.class)
                    .findInstallation("ui-approved-v1");
            assertNotNull(installed, "installation submitted through global UI persists after reload");
            assertEquals("/opt/cloudattack", installed.getHome());
            assertEquals("1.1.0", installed.getExpectedVersion());
            assertEquals("a".repeat(64), installed.getExpectedSha256());
            assertEquals(120, installed.getTimeoutSeconds());
            page = web.goTo("configureTools/");
            installationRow = page.getFirstByXPath(
                    "//div[contains(@class,'repeated-chunk')][.//div[contains(@class,'jenkins-form-label') and normalize-space(.)='Installation name']]");
            assertNotNull(installationRow, "saved installation row is rendered after reload");
            assertInstallationValues(
                    installationRow, "ui-approved-v1", "/opt/cloudattack", "1.1.0", "a".repeat(64), "120");

            FreeStyleProject job = j.createFreeStyleProject("installation-picker");
            job.getBuildersList().add(new CloudAttackBuilder("", "IAM_JSON", "plans/input.json"));
            HtmlPage jobPage = web.goTo("job/installation-picker/configure");
            HtmlSelect installationPicker = jobPage.getFirstByXPath("//select[contains(@name, 'installationName')]");
            assertNotNull(installationPicker, "job configuration renders the installation selector");
            assertTrue(installationPicker.getOptions().stream()
                    .anyMatch(option -> "ui-approved-v1".equals(option.getValueAttribute())));
            installationPicker.getOptionByValue("ui-approved-v1").setSelected(true);
            HtmlElement saveJob = jobPage.getFirstByXPath(
                    "//button[@name='Submit' or normalize-space()='Save'] | //input[@name='Submit' or @value='Save']");
            assertNotNull(saveJob, "job configuration save control is present");
            saveJob.click();
            assertEquals(
                    "ui-approved-v1",
                    job.getBuildersList().get(CloudAttackBuilder.class).getInstallationName());
            assertNotNull(job);
        }

        j.restart();
        CloudAttackToolInstallation restartedInstallation = Jenkins.get()
                .getDescriptorByType(CloudAttackToolInstallation.DescriptorImpl.class)
                .findInstallation("ui-approved-v1");
        assertNotNull(restartedInstallation, "global CLI installation survives a controller restart");
        assertEquals("/opt/cloudattack", restartedInstallation.getHome());
        assertEquals("1.1.0", restartedInstallation.getExpectedVersion());
        assertEquals("a".repeat(64), restartedInstallation.getExpectedSha256());
        assertEquals(120, restartedInstallation.getTimeoutSeconds());
        FreeStyleProject restartedJob = Jenkins.get().getItemByFullName("installation-picker", FreeStyleProject.class);
        assertNotNull(restartedJob, "job configuration survives a controller restart");
        assertEquals(
                "ui-approved-v1",
                restartedJob.getBuildersList().get(CloudAttackBuilder.class).getInstallationName());
    }

    @Test
    void invalidConfigurationAndAutomaticInstallerAreRejected(JenkinsRule j) throws Exception {
        try (var web = j.createWebClient()) {
            web.getOptions().setJavaScriptEnabled(true);
            HtmlPage page = web.goTo("configureTools/");
            HtmlElement add = page.getFirstByXPath(
                    "//*[self::button or self::a or self::input][contains(., 'Add CloudAttack Community CLI') or @value='Add CloudAttack Community CLI']");
            assertNotNull(add, "global Tools page exposes installation control");
            add.click();
            page = web.getCurrentWindow().getEnclosedPage() instanceof HtmlPage current ? current : page;
            HtmlElement row = page.getFirstByXPath(
                    "//div[contains(@class,'repeated-chunk')][.//div[contains(@class,'jenkins-form-label') and normalize-space(.)='Installation name']]");
            assertNotNull(row, "Add control creates installation fields");
            setInstallationValues(row, "ui-invalid", "/opt/cloudattack", "1.1.0", "not-a-sha256", "120");
            HtmlElement save = page.getFirstByXPath(
                    "//button[@name='Submit' or normalize-space()='Save'] | //input[@name='Submit' or @value='Save']");
            assertNotNull(save);
            assertThrows(FailingHttpStatusCodeException.class, save::click);
            assertNull(
                    j.jenkins
                            .getDescriptorByType(CloudAttackToolInstallation.DescriptorImpl.class)
                            .findInstallation("ui-invalid"),
                    "server rejects invalid global tool configuration");
        }

        CloudAttackToolInstallation.DescriptorImpl descriptor =
                j.jenkins.getDescriptorByType(CloudAttackToolInstallation.DescriptorImpl.class);
        assertEquals(0, descriptor.getDefaultInstallers().size());
        assertEquals(hudson.util.FormValidation.Kind.ERROR, descriptor.doCheckExpectedSha256("not-a-sha256").kind);

        CloudAttackToolInstallation installation =
                new CloudAttackToolInstallation("manual-only", "/opt/cloudattack", "1.1.0", "b".repeat(64), 60);
        installation.getProperties().add(new InstallSourceProperty(List.of(new TestInstaller())));
        assertTrue(installation.hasAutomaticInstallers());
        assertThrows(IllegalStateException.class, () -> installation.forNode(j.jenkins, TaskListener.NULL));

        installation.getProperties().clear();
        assertFalse(installation.hasAutomaticInstallers());
    }

    private static void assertFieldRendered(HtmlPage page, String label) {
        assertTrue(page.asNormalizedText().contains(label), "missing field label: " + label);
    }

    private static void setInstallationValues(HtmlElement row, String... values) {
        List<HtmlInput> inputs =
                row.getByXPath(".//input").stream().map(HtmlInput.class::cast).toList();
        assertEquals(values.length, inputs.size(), "five installation inputs are present");
        for (int i = 0; i < values.length; i++) {
            inputs.get(i).setValueAttribute(values[i]);
            assertEquals(values[i], inputs.get(i).getValueAttribute());
        }
    }

    private static void assertInstallationValues(HtmlElement row, String... values) {
        List<HtmlInput> inputs =
                row.getByXPath(".//input").stream().map(HtmlInput.class::cast).toList();
        assertEquals(values.length, inputs.size(), "five persisted installation inputs are present");
        for (int i = 0; i < values.length; i++) {
            assertEquals(values[i], inputs.get(i).getValueAttribute(), "persisted field at index " + i);
        }
    }

    private static final class TestInstaller extends ToolInstaller {
        TestInstaller() {
            super("");
        }

        @Override
        public FilePath performInstallation(ToolInstallation tool, Node node, TaskListener log)
                throws IOException, InterruptedException {
            throw new AssertionError("Automatic installer must never execute through CloudAttack.");
        }
    }
}
