package io.jenkins.plugins.cloudattack;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import hudson.model.FreeStyleBuild;
import hudson.model.FreeStyleProject;
import hudson.tasks.Builder;
import hudson.util.FormValidation;
import java.util.Arrays;
import jenkins.model.Jenkins;
import org.jenkinsci.Symbol;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;

@WithJenkins
class CloudAttackBuilderTest {
    @Test
    void pluginStartsAndRegistersBuildStepAndPipelineSymbol(JenkinsRule j) {
        CloudAttackBuilder.DescriptorImpl descriptor =
                Jenkins.get().getDescriptorByType(CloudAttackBuilder.DescriptorImpl.class);
        assertNotNull(descriptor);
        assertTrue(Jenkins.get().getDescriptorList(Builder.class).contains(descriptor));
        assertEquals("CloudAttack Security", descriptor.getDisplayName());
        assertNotNull(Jenkins.get().getDescriptorByType(CloudAttackToolInstallation.DescriptorImpl.class));
        Symbol symbol = CloudAttackBuilder.DescriptorImpl.class.getAnnotation(Symbol.class);
        assertNotNull(symbol);
        assertTrue(Arrays.asList(symbol.value()).contains("cloudAttack"));
    }

    @Test
    void jobConfigurationSurvivesJenkinsConfigRoundTrip(JenkinsRule j) throws Exception {
        CloudAttackToolInstallation.DescriptorImpl toolDescriptor =
                Jenkins.get().getDescriptorByType(CloudAttackToolInstallation.DescriptorImpl.class);
        toolDescriptor.setInstallations(
                new CloudAttackToolInstallation("approved-v1", "/opt/cloudattack", "1.1.0", "a".repeat(64), 120));
        toolDescriptor.save();

        FreeStyleProject job = j.createFreeStyleProject();
        job.getBuildersList().add(new CloudAttackBuilder("approved-v1", "TERRAFORM_PLAN_JSON", "plans/current.json"));

        j.configRoundtrip(job);

        CloudAttackBuilder configured = job.getBuildersList().get(CloudAttackBuilder.class);
        assertNotNull(configured);
        assertEquals("approved-v1", configured.getInstallationName());
        assertEquals("TERRAFORM_PLAN_JSON", configured.getInputType());
        assertEquals("plans/current.json", configured.getInputPath());
        assertEquals(null, configured.getPolicyInstallationName(), "saved pre-policy jobs retain built-in defaults");
    }

    @Test
    void rejectsInvalidConfigurationAndDescriptorInput(JenkinsRule j) {
        assertThrows(
                IllegalArgumentException.class,
                () -> new CloudAttackBuilder("approved-v1", "IAM_JSON", "../outside.json"));
        FormValidation result = j.jenkins
                .getDescriptorByType(CloudAttackBuilder.DescriptorImpl.class)
                .doCheckInputPath("C:\\outside.json");
        assertEquals(FormValidation.Kind.ERROR, result.kind);
    }

    @Test
    void controllerExecutionFailsClosedAndNeverReportsASuccessfulScan(JenkinsRule j) throws Exception {
        FreeStyleProject job = j.createFreeStyleProject();
        job.getBuildersList().add(new CloudAttackBuilder("approved-v1", "IAM_JSON", "iam.json"));

        FreeStyleBuild build = j.buildAndAssertStatus(hudson.model.Result.FAILURE, job);

        j.assertLogContains("execution=controller-rejected", build);
        j.assertLogContains("CloudAttack scans must run on a build agent", build);
        assertFalse(build.getLog().contains("execution=completed"));
        assertNotNull(build.getAction(CloudAttackRunAction.class));
        assertEquals(
                "NOT_RUN",
                build.getAction(CloudAttackRunAction.class).getScans().get(0).getStatus());
    }

    @Test
    void administratorInstallationRejectsUnsupportedIdentityAndUnsafeTimeout(JenkinsRule j) throws Exception {
        CloudAttackToolInstallation.DescriptorImpl descriptor =
                Jenkins.get().getDescriptorByType(CloudAttackToolInstallation.DescriptorImpl.class);
        assertNotNull(descriptor);
        assertEquals("CloudAttack Community CLI", descriptor.getDisplayName());

        CloudAttackToolInstallation installation =
                new CloudAttackToolInstallation("approved-v1", "/opt/cloudattack", "1.1.0", "a".repeat(64), 120);
        descriptor.setInstallations(installation);
        j.configRoundtrip();
        descriptor = Jenkins.get().getDescriptorByType(CloudAttackToolInstallation.DescriptorImpl.class);
        assertEquals("approved-v1", descriptor.findInstallation("approved-v1").getName());
        assertEquals(
                "/opt/cloudattack", descriptor.findInstallation("approved-v1").getHome());
        assertEquals("1.1.0", descriptor.findInstallation("approved-v1").getExpectedVersion());
        assertEquals("a".repeat(64), descriptor.findInstallation("approved-v1").getExpectedSha256());
        assertEquals(120, descriptor.findInstallation("approved-v1").getTimeoutSeconds());

        assertThrows(
                IllegalArgumentException.class,
                () -> new CloudAttackToolInstallation("bad", "/opt/cloudattack", "1.1.2", "a".repeat(64), 120));
        assertThrows(
                IllegalArgumentException.class,
                () -> new CloudAttackToolInstallation("bad", "/opt/cloudattack", "1.1.0", "not-a-hash", 120));
        assertThrows(
                IllegalArgumentException.class,
                () -> new CloudAttackToolInstallation("bad", "/opt/cloudattack", "1.1.0", "a".repeat(64), 601));
        assertThrows(
                IllegalArgumentException.class,
                () -> new CloudAttackToolInstallation("bad", "relative/cloudattack", "1.1.0", "a".repeat(64), 120));
        assertEquals(FormValidation.Kind.OK, descriptor.doCheckHome(new java.io.File("/opt/cloudattack")).kind);
        assertEquals(FormValidation.Kind.ERROR, descriptor.doCheckExpectedVersion("1.1.2").kind);
    }
}
