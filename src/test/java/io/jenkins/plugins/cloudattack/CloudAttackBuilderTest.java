package io.jenkins.plugins.cloudattack;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
        assertEquals("CloudAttack Security (foundation only)", descriptor.getDisplayName());
        Symbol symbol = CloudAttackBuilder.DescriptorImpl.class.getAnnotation(Symbol.class);
        assertNotNull(symbol);
        assertTrue(Arrays.asList(symbol.value()).contains("cloudAttack"));
    }

    @Test
    void jobConfigurationSurvivesJenkinsConfigRoundTrip(JenkinsRule j) throws Exception {
        FreeStyleProject job = j.createFreeStyleProject();
        job.getBuildersList().add(new CloudAttackBuilder("plans/current.json"));

        j.configRoundtrip(job);

        CloudAttackBuilder configured = job.getBuildersList().get(CloudAttackBuilder.class);
        assertNotNull(configured);
        assertEquals("plans/current.json", configured.getInputPath());
    }

    @Test
    void rejectsInvalidConfigurationAndDescriptorInput(JenkinsRule j) {
        assertThrows(IllegalArgumentException.class, () -> new CloudAttackBuilder("../outside.json"));
        FormValidation result = j.jenkins
                .getDescriptorByType(CloudAttackBuilder.DescriptorImpl.class)
                .doCheckInputPath("C:\\outside.json");
        assertEquals(FormValidation.Kind.ERROR, result.kind);
    }

    @Test
    void foundationBuildFailsAndNeverReportsASuccessfulScan(JenkinsRule j) throws Exception {
        FreeStyleProject job = j.createFreeStyleProject();
        job.getBuildersList().add(new CloudAttackBuilder("plans/current.json"));

        FreeStyleBuild build = j.buildAndAssertStatus(hudson.model.Result.FAILURE, job);

        j.assertLogContains("no security scan was performed", build);
        j.assertLogContains("CloudAttack scan unavailable", build);
    }
}
