package io.jenkins.plugins.cloudattack;

import hudson.AbortException;
import hudson.EnvVars;
import hudson.Extension;
import hudson.FilePath;
import hudson.Launcher;
import hudson.model.Computer;
import hudson.model.Executor;
import hudson.model.Node;
import hudson.model.TaskListener;
import hudson.tasks.BuildStepDescriptor;
import hudson.tasks.Builder;
import hudson.util.FormValidation;
import hudson.util.ListBoxModel;
import java.io.IOException;
import java.time.Duration;
import jenkins.model.Jenkins;
import jenkins.tasks.SimpleBuildStep;
import org.jenkinsci.Symbol;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.DataBoundSetter;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.verb.POST;

/** Native build step that runs the administrator-selected CloudAttack CLI on its assigned agent. */
public final class CloudAttackBuilder extends Builder implements SimpleBuildStep {
    private static final long serialVersionUID = 1L;
    private static final int MAX_VERSION_OUTPUT_BYTES = 4096;

    private final String installationName;
    private final String inputType;
    private final String inputPath;
    private String policyInstallationName;

    @DataBoundConstructor
    public CloudAttackBuilder(String installationName, String inputType, String inputPath) {
        this.installationName = trimToNull(installationName);
        this.inputType = trimToNull(inputType);
        this.inputPath = inputPath == null || inputPath.isBlank()
                ? null
                : WorkspaceRelativePath.of(inputPath).value();
    }

    public String getInstallationName() {
        return installationName;
    }

    public String getInputType() {
        return inputType;
    }

    public String getInputPath() {
        return inputPath;
    }

    public String getPolicyInstallationName() {
        return policyInstallationName;
    }

    @DataBoundSetter
    public void setPolicyInstallationName(String policyInstallationName) {
        this.policyInstallationName = trimToNull(policyInstallationName);
    }

    @Override
    public void perform(
            hudson.model.Run<?, ?> run, FilePath workspace, EnvVars env, Launcher launcher, TaskListener listener)
            throws InterruptedException, IOException {
        CloudAttackRunAction.ScanHandle scan = CloudAttackRunAction.begin(
                run, policyInstallationName == null ? "Built-in defaults" : policyInstallationName, inputType);
        if (!scan.isRecorded()) {
            failClosed(
                    listener,
                    "report=scan-limit-reached",
                    "This build has reached the CloudAttack report limit.",
                    scan,
                    "scan-limit-reached");
        }
        Executor executor = run.getExecutor();
        Computer computer = executor == null ? null : executor.getOwner();
        Node node = computer == null ? null : computer.getNode();
        if (computer == null || computer == Jenkins.get().toComputer() || node == null || node == Jenkins.get()) {
            failClosed(
                    listener,
                    "execution=controller-rejected",
                    "CloudAttack scans must run on a build agent.",
                    scan,
                    "controller-execution-rejected");
            return;
        }
        if (workspace == null) {
            failClosed(
                    listener,
                    "configuration=workspace-unavailable",
                    "CloudAttack requires an assigned build workspace.",
                    scan,
                    "workspace-unavailable");
            return;
        }
        if (installationName == null) {
            failClosed(
                    listener,
                    "configuration=installation-missing",
                    "CloudAttack trusted CLI installation is not selected. Choose an administrator-managed installation in the job configuration.",
                    scan,
                    "installation-missing");
            return;
        }
        if (inputType == null) {
            failClosed(
                    listener,
                    "configuration=input-type-missing",
                    "CloudAttack input type is not selected. Choose a supported input type in the job configuration.",
                    scan,
                    "input-type-missing");
            return;
        }
        if (inputPath == null) {
            failClosed(
                    listener,
                    "configuration=input-path-missing",
                    "CloudAttack workspace-relative input path is missing. Set the input path in the job configuration.",
                    scan,
                    "input-path-missing");
            return;
        }

        EngineCommand.InputType parsedType;
        try {
            parsedType = EngineCommand.InputType.valueOf(inputType);
        } catch (IllegalArgumentException e) {
            failClosed(
                    listener,
                    "configuration=invalid-input-type",
                    "CloudAttack input type is not supported.",
                    scan,
                    "invalid-input-type");
            return;
        }

        CloudAttackToolInstallation.DescriptorImpl toolDescriptor =
                Jenkins.get().getDescriptorByType(CloudAttackToolInstallation.DescriptorImpl.class);
        CloudAttackToolInstallation selected =
                toolDescriptor == null ? null : toolDescriptor.findInstallation(installationName);
        if (selected == null) {
            failClosed(
                    listener,
                    "installation=unavailable",
                    "The selected CloudAttack installation is unavailable. Ask a Jenkins administrator to configure it.",
                    scan,
                    "installation-unavailable");
            return;
        }
        if (selected.hasAutomaticInstallers()) {
            failClosed(
                    listener,
                    "installation=automatic-provisioning-rejected",
                    "Automatic CloudAttack installation is unsupported. Provision the executable manually on the build agent.",
                    scan,
                    "automatic-provisioning-rejected");
            return;
        }

        EnginePolicy policy = EnginePolicy.defaults();
        if (policyInstallationName != null) {
            CloudAttackPolicyInstallation.DescriptorImpl policyDescriptor =
                    Jenkins.get().getDescriptorByType(CloudAttackPolicyInstallation.DescriptorImpl.class);
            CloudAttackPolicyInstallation selectedPolicy =
                    policyDescriptor == null ? null : policyDescriptor.findInstallation(policyInstallationName);
            if (selectedPolicy == null) {
                failClosed(
                        listener,
                        "policy=unavailable",
                        "The selected CloudAttack policy is unavailable. Ask a Jenkins administrator to configure it.",
                        scan,
                        "policy-unavailable");
                return;
            }
            if (selectedPolicy.hasAutomaticInstallers()) {
                failClosed(
                        listener,
                        "policy=automatic-provisioning-rejected",
                        "Automatic CloudAttack policy installation is unsupported. Provision policy files manually.",
                        scan,
                        "automatic-policy-provisioning-rejected");
                return;
            }
            selectedPolicy = selectedPolicy.forNode(node, listener);
            policy = selectedPolicy.toEnginePolicy();
        }
        scan.policy(
                policy.name(),
                policy.mode().cliValue(),
                policy.minimumSeverity().name());

        CloudAttackToolInstallation nodeInstallation = selected.forNode(node, listener);
        EngineInstallation installation = nodeInstallation.toEngineInstallation();
        EngineCommand command =
                EngineCommand.scan(parsedType, WorkspaceRelativePath.of(inputPath), EngineOutputFormat.JSON, policy);
        EngineExecutionResult result;
        try {
            result = new LauncherEngineExecutor()
                    .execute(
                            installation,
                            command,
                            run,
                            workspace,
                            launcher,
                            Duration.ofSeconds(installation.timeoutSeconds()),
                            MAX_VERSION_OUTPUT_BYTES,
                            listener);
        } catch (InterruptedException e) {
            boolean interrupted = Thread.interrupted();
            try {
                scan.finish("NOT_RUN", "execution-interrupted", null);
            } catch (IOException saveFailure) {
                e.addSuppressed(saveFailure);
                listener.getLogger().println("CloudAttack cancellation report update failed.");
            } finally {
                if (interrupted) {
                    Thread.currentThread().interrupt();
                }
            }
            throw e;
        } catch (IOException e) {
            scan.finish("ERROR", "adapter-io-error", null);
            throw e;
        }
        switch (result.status()) {
            case COMPLETED -> {
                scan.finish(
                        "incomplete".equals(result.analysisStatus()) ? "INCOMPLETE" : "COMPLETE", "", result.report());
                listener.getLogger()
                        .printf(
                                "CloudAttack execution=completed engineVersion=%s analysis=%s findings=%d policy=%s policyMode=%s minimumSeverity=%s incompletePolicy=%s gateDecision=%s exitCode=%d%n",
                                result.engineVersion(),
                                result.analysisStatus(),
                                result.findingCount(),
                                policy.name(),
                                result.gateMode(),
                                policy.minimumSeverity().name(),
                                policy.incompleteAnalysis().cliValue(),
                                result.gateDecision(),
                                result.exitCode());
                if ("incomplete".equals(result.analysisStatus())) {
                    listener.getLogger()
                            .println(
                                    "CloudAttack analysis is incomplete; the selected administrator policy allows reporting it.");
                }
            }
            case GATE_BLOCKED -> {
                scan.finish("GATE_BLOCKED", "", result.report());
                listener.getLogger()
                        .printf(
                                "CloudAttack execution=completed analysis=%s findings=%d policy=%s policyMode=%s minimumSeverity=%s gateDecision=blocked exitCode=%d%n",
                                result.analysisStatus(),
                                result.findingCount(),
                                policy.name(),
                                result.gateMode(),
                                policy.minimumSeverity().name(),
                                result.exitCode());
                failClosed(listener, "gate=blocked", "CloudAttack security gate blocked the build.", scan, "");
            }
            case INCOMPLETE_ANALYSIS -> {
                scan.finish("INCOMPLETE", "", result.report());
                listener.getLogger()
                        .printf(
                                "CloudAttack execution=incomplete analysis=%s findings=%d policy=%s policyMode=%s minimumSeverity=%s gateDecision=%s exitCode=%d%n",
                                result.analysisStatus(),
                                result.findingCount(),
                                policy.name(),
                                result.gateMode(),
                                policy.minimumSeverity().name(),
                                result.gateDecision(),
                                result.exitCode());
                failClosed(
                        listener,
                        "analysis=incomplete",
                        "CloudAttack analysis was incomplete; the build is failing closed.",
                        scan,
                        "");
            }
            case TIMED_OUT -> {
                scan.finish("TIMED_OUT", "scanner-timeout", null);
                listener.getLogger().println("CloudAttack execution=timeout; the agent process was terminated.");
                failClosed(
                        listener,
                        "execution=timeout",
                        "CloudAttack scan timed out; no successful scan was recorded.",
                        scan,
                        "scanner-timeout");
            }
            case EXECUTION_ERROR -> {
                String diagnostic =
                        result.diagnosticCode().isBlank() ? "engine-execution-failed" : result.diagnosticCode();
                scan.finish("ERROR", diagnostic, null);
                if (!result.diagnosticCode().isBlank()) {
                    listener.getLogger().println("CloudAttack engineDiagnostic=" + result.diagnosticCode());
                }
                listener.getLogger()
                        .printf(
                                "CloudAttack execution=error exitCode=%d; no successful scan was recorded.%n",
                                result.exitCode());
                failClosed(
                        listener,
                        "execution=error",
                        "CloudAttack scan failed. Verify the trusted engine installation, input file, and scanner output.",
                        scan,
                        diagnostic);
            }
        }
    }

    private static String trimToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static void failClosed(
            TaskListener listener,
            String status,
            String message,
            CloudAttackRunAction.ScanHandle scan,
            String diagnosticCode)
            throws IOException {
        String currentStatus = scan.getStatus();
        if (currentStatus != null
                && !"COMPLETE".equals(currentStatus)
                && !"GATE_BLOCKED".equals(currentStatus)
                && !"INCOMPLETE".equals(currentStatus)
                && !"ERROR".equals(currentStatus)
                && !"TIMED_OUT".equals(currentStatus)) {
            scan.finish("NOT_RUN", diagnosticCode, null);
        }
        String assessment = switch (currentStatus == null ? "" : currentStatus) {
            case "COMPLETE", "GATE_BLOCKED" -> "complete";
            case "INCOMPLETE" -> "incomplete";
            default -> "unavailable";
        };
        String report = "complete".equals(assessment) || "incomplete".equals(assessment) ? "persisted" : "not-produced";
        String gateDecision = "GATE_BLOCKED".equals(currentStatus) || "INCOMPLETE".equals(currentStatus)
                ? "blocked"
                : "not-evaluated";
        listener.getLogger()
                .println("CloudAttack " + status + "; assessment=" + assessment + " report=" + report
                        + " gateDecision=" + gateDecision + " scanRecord="
                        + (scan.isRecorded() ? "persisted" : "omitted") + " Jenkins build outcome=FAILURE.");
        throw new AbortException(message);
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
            return "CloudAttack Security";
        }

        // Read-only, permission-gated installation names; no state, filesystem, or network access.
        @SuppressWarnings("lgtm[jenkins/csrf]")
        public ListBoxModel doFillInstallationNameItems() {
            ListBoxModel items = new ListBoxModel();
            if (!Jenkins.get().hasPermission(Jenkins.READ)) {
                return items;
            }
            items.add("Select an administrator-managed installation", "");
            CloudAttackToolInstallation.DescriptorImpl descriptor =
                    Jenkins.get().getDescriptorByType(CloudAttackToolInstallation.DescriptorImpl.class);
            if (descriptor != null) {
                for (CloudAttackToolInstallation installation : descriptor.getInstallations()) {
                    items.add(installation.getName(), installation.getName());
                }
            }
            return items;
        }

        // Bounded static enum choices; no state, filesystem, or network access.
        @SuppressWarnings("lgtm[jenkins/csrf]")
        public ListBoxModel doFillInputTypeItems() {
            ListBoxModel items = new ListBoxModel();
            if (!Jenkins.get().hasPermission(Jenkins.READ)) {
                return items;
            }
            items.add("AWS IAM role inventory JSON", EngineCommand.InputType.IAM_JSON.name());
            items.add("Terraform plan JSON", EngineCommand.InputType.TERRAFORM_PLAN_JSON.name());
            return items;
        }

        // Read-only, permission-gated policy names; no state, filesystem, or network access.
        @SuppressWarnings("lgtm[jenkins/csrf]")
        public ListBoxModel doFillPolicyInstallationNameItems() {
            ListBoxModel items = new ListBoxModel();
            if (!Jenkins.get().hasPermission(Jenkins.READ)) {
                return items;
            }
            items.add("Built-in defaults (report-only, high, incomplete block)", "");
            CloudAttackPolicyInstallation.DescriptorImpl descriptor =
                    Jenkins.get().getDescriptorByType(CloudAttackPolicyInstallation.DescriptorImpl.class);
            if (descriptor != null) {
                for (CloudAttackPolicyInstallation policy : descriptor.getInstallations()) {
                    items.add(policy.getName(), policy.getName());
                }
            }
            return items;
        }

        @POST
        public FormValidation doCheckInstallationName(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.READ);
            CloudAttackToolInstallation.DescriptorImpl descriptor =
                    Jenkins.get().getDescriptorByType(CloudAttackToolInstallation.DescriptorImpl.class);
            if (descriptor == null || descriptor.findInstallation(value) == null) {
                return FormValidation.error("Select an administrator-managed CloudAttack installation.");
            }
            return FormValidation.ok();
        }

        @POST
        public FormValidation doCheckPolicyInstallationName(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.READ);
            if (value == null || value.isBlank()) {
                return FormValidation.ok("Built-in report-only/high/block defaults");
            }
            CloudAttackPolicyInstallation.DescriptorImpl descriptor =
                    Jenkins.get().getDescriptorByType(CloudAttackPolicyInstallation.DescriptorImpl.class);
            if (descriptor == null || descriptor.findInstallation(value) == null) {
                return FormValidation.error("Select an administrator-managed CloudAttack policy.");
            }
            return FormValidation.ok();
        }

        @POST
        public FormValidation doCheckInputType(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.READ);
            try {
                EngineCommand.InputType.valueOf(value);
                return FormValidation.ok();
            } catch (RuntimeException e) {
                return FormValidation.error("Select AWS IAM role inventory JSON or Terraform plan JSON.");
            }
        }

        @POST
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
