package io.jenkins.plugins.cloudattack;

import hudson.AbortException;
import hudson.EnvVars;
import hudson.Extension;
import hudson.FilePath;
import hudson.Launcher;
import hudson.model.TaskListener;
import hudson.tasks.BuildStepDescriptor;
import hudson.tasks.Builder;
import hudson.util.FormValidation;
import java.io.IOException;
import jenkins.model.Jenkins;
import jenkins.tasks.SimpleBuildStep;
import org.jenkinsci.Symbol;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.QueryParameter;

/** CAJ1 foundation step. CAJ1 deliberately does not execute a security scan. */
public final class CloudAttackBuilder extends Builder implements SimpleBuildStep {
    private static final long serialVersionUID = 1L;

    private final String inputPath;

    @DataBoundConstructor
    public CloudAttackBuilder(String inputPath) {
        this.inputPath = WorkspaceRelativePath.of(inputPath).value();
    }

    public String getInputPath() {
        return inputPath;
    }

    @Override
    public void perform(
            hudson.model.Run<?, ?> run, FilePath workspace, EnvVars env, Launcher launcher, TaskListener listener)
            throws InterruptedException, IOException {
        failClosed(listener);
    }

    private void failClosed(TaskListener listener) throws AbortException {
        listener.getLogger()
                .println(
                        "CloudAttack CAJ1 foundation: engine execution is unavailable; no security scan was performed.");
        throw new AbortException(
                "CloudAttack scan unavailable. The build is failing closed; no security scan was performed.");
    }

    @Extension
    @Symbol("cloudAttack")
    public static final class DescriptorImpl extends BuildStepDescriptor<Builder> {
        private static final long serialVersionUID = 1L;

        @Override
        public boolean isApplicable(Class<? extends hudson.model.AbstractProject> jobType) {
            return true;
        }

        @Override
        public String getDisplayName() {
            return "CloudAttack Security (foundation only)";
        }

        public FormValidation doCheckInputPath(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.READ);
            try {
                WorkspaceRelativePath.of(value);
                return FormValidation.ok("Workspace-relative path");
            } catch (IllegalArgumentException e) {
                return FormValidation.error(e.getMessage());
            }
        }
    }
}
