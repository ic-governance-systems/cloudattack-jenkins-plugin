package io.jenkins.plugins.cloudattack;

import hudson.Extension;
import hudson.model.Descriptor;
import hudson.model.Node;
import hudson.model.TaskListener;
import hudson.slaves.NodeSpecific;
import hudson.tools.InstallSourceProperty;
import hudson.tools.ToolDescriptor;
import hudson.tools.ToolInstallation;
import hudson.util.FormValidation;
import hudson.util.ListBoxModel;
import java.io.File;
import java.io.IOException;
import java.util.List;
import jenkins.model.Jenkins;
import net.sf.json.JSONObject;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.StaplerRequest2;
import org.kohsuke.stapler.verb.POST;

/** Administrator-managed gate settings and pinned baseline/exception files on build agents. */
public final class CloudAttackPolicyInstallation extends ToolInstallation
        implements NodeSpecific<CloudAttackPolicyInstallation> {
    private static final long serialVersionUID = 1L;
    private static final int MAX_NAME_LENGTH = 80;

    private final EnginePolicy.Mode mode;
    private final EnginePolicy.Severity minimumSeverity;
    private final EnginePolicy.IncompleteAnalysis incompleteAnalysis;
    private final String baselineFile;
    private final String baselineSha256;
    private final String exceptionsFile;
    private final String exceptionsSha256;

    @DataBoundConstructor
    public CloudAttackPolicyInstallation(
            String name,
            String home,
            String mode,
            String minimumSeverity,
            String incompleteAnalysis,
            String baselineFile,
            String baselineSha256,
            String exceptionsFile,
            String exceptionsSha256) {
        super(requireName(name), requirePolicyDirectory(home), List.of());
        this.mode = EnginePolicy.Mode.parse(mode);
        this.minimumSeverity = EnginePolicy.Severity.parse(minimumSeverity);
        this.incompleteAnalysis = EnginePolicy.IncompleteAnalysis.parse(incompleteAnalysis);
        this.baselineFile = requireOptionalFilename(baselineFile, "baseline");
        this.baselineSha256 = requireOptionalDigest(baselineSha256, this.baselineFile, "baseline");
        this.exceptionsFile = requireOptionalFilename(exceptionsFile, "exceptions");
        this.exceptionsSha256 = requireOptionalDigest(exceptionsSha256, this.exceptionsFile, "exceptions");
    }

    public String getMode() {
        return mode.cliValue();
    }

    public String getMinimumSeverity() {
        return minimumSeverity.name();
    }

    public String getIncompleteAnalysis() {
        return incompleteAnalysis.cliValue();
    }

    public String getBaselineFile() {
        return baselineFile;
    }

    public String getBaselineSha256() {
        return baselineSha256;
    }

    public String getExceptionsFile() {
        return exceptionsFile;
    }

    public String getExceptionsSha256() {
        return exceptionsSha256;
    }

    boolean hasAutomaticInstallers() {
        return getProperties().stream()
                .filter(InstallSourceProperty.class::isInstance)
                .map(InstallSourceProperty.class::cast)
                .anyMatch(property -> !property.installers.isEmpty());
    }

    EnginePolicy toEnginePolicy() {
        return new EnginePolicy(
                getName(),
                getHome(),
                mode,
                minimumSeverity,
                incompleteAnalysis,
                baselineFile,
                baselineSha256,
                exceptionsFile,
                exceptionsSha256);
    }

    @Override
    public CloudAttackPolicyInstallation forNode(Node node, TaskListener log) throws IOException, InterruptedException {
        if (hasAutomaticInstallers()) {
            throw new IllegalStateException("Automatic policy installation is unsupported; provision files manually.");
        }
        return new CloudAttackPolicyInstallation(
                getName(),
                translateFor(node, log),
                getMode(),
                getMinimumSeverity(),
                getIncompleteAnalysis(),
                baselineFile,
                baselineSha256,
                exceptionsFile,
                exceptionsSha256);
    }

    private static String requireName(String value) {
        if (value == null
                || value.isBlank()
                || value.length() > MAX_NAME_LENGTH
                || value.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("Policy name must contain 1 to 80 printable characters.");
        }
        return value.trim();
    }

    private static String requirePolicyDirectory(String value) {
        if (value == null
                || value.isBlank()
                || value.length() > 4096
                || value.chars().anyMatch(Character::isISOControl)
                || value.indexOf('$') >= 0
                || value.indexOf('%') >= 0) {
            throw new IllegalArgumentException("Enter an absolute, administrator-managed policy directory on agents.");
        }
        String path = value.trim();
        if (!(path.startsWith("/") || path.startsWith("\\\\") || path.matches("(?i)^[A-Z]:[/\\\\].*"))) {
            throw new IllegalArgumentException("Policy directory must be absolute for the configured agent platform.");
        }
        return path;
    }

    private static String requireOptionalFilename(String value, String label) {
        String normalized = value == null || value.isBlank() ? null : value.trim();
        if (normalized == null) {
            return null;
        }
        if (normalized.length() > 128
                || !normalized.matches("[A-Za-z0-9][A-Za-z0-9._-]*")
                || normalized.equals(".")
                || normalized.equals("..")) {
            throw new IllegalArgumentException(label + " file must be a simple file name inside the policy directory.");
        }
        return normalized;
    }

    private static String requireOptionalDigest(String value, String filename, String label) {
        String normalized = value == null || value.isBlank() ? null : value.trim();
        if (filename == null) {
            if (normalized != null) {
                throw new IllegalArgumentException(label + " SHA-256 requires a configured " + label + " file.");
            }
            return null;
        }
        if (normalized == null || !normalized.matches("(?i)[0-9a-f]{64}")) {
            throw new IllegalArgumentException(label + " file requires an expected 64-character SHA-256.");
        }
        return normalized;
    }

    @Extension
    public static final class DescriptorImpl extends ToolDescriptor<CloudAttackPolicyInstallation> {
        public DescriptorImpl() {
            load();
        }

        @Override
        public String getDisplayName() {
            return "CloudAttack Security Policy";
        }

        @Override
        public List<? extends hudson.tools.ToolInstaller> getDefaultInstallers() {
            return List.of();
        }

        @Override
        public List<hudson.tools.ToolPropertyDescriptor> getPropertyDescriptors() {
            return List.of();
        }

        public CloudAttackPolicyInstallation findInstallation(String name) {
            if (name == null) {
                return null;
            }
            for (CloudAttackPolicyInstallation installation : getInstallations()) {
                if (name.equals(installation.getName())) {
                    return installation;
                }
            }
            return null;
        }

        @Override
        public boolean configure(StaplerRequest2 req, JSONObject json) throws Descriptor.FormException {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            boolean configured = super.configure(req, json);
            save();
            return configured;
        }

        @POST
        public FormValidation doCheckName(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            try {
                requireName(value);
                return FormValidation.ok();
            } catch (IllegalArgumentException e) {
                return FormValidation.error(e.getMessage());
            }
        }

        public FormValidation doCheckHome(File value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            if (value == null || value.getPath().isBlank()) {
                return FormValidation.error("Enter the administrator-managed policy directory on agents.");
            }
            try {
                requirePolicyDirectory(value.getPath().replace('\\', '/'));
                return FormValidation.ok(
                        "The directory and pinned policy files will be checked on the assigned agent.");
            } catch (IllegalArgumentException e) {
                return FormValidation.error(e.getMessage());
            }
        }

        // Bounded static choices; ADMINISTER is required and no state or external resource is accessed.
        @SuppressWarnings("lgtm[jenkins/csrf]")
        public ListBoxModel doFillModeItems() {
            ListBoxModel items = new ListBoxModel();
            if (!Jenkins.get().hasPermission(Jenkins.ADMINISTER)) {
                return items;
            }
            items.add("Report only", EnginePolicy.Mode.REPORT_ONLY.cliValue());
            items.add("New or changed", EnginePolicy.Mode.NEW_OR_CHANGED.cliValue());
            items.add("All findings", EnginePolicy.Mode.ALL.cliValue());
            return items;
        }

        // Bounded static enum choices; ADMINISTER is required and no state or external resource is accessed.
        @SuppressWarnings("lgtm[jenkins/csrf]")
        public ListBoxModel doFillMinimumSeverityItems() {
            ListBoxModel items = new ListBoxModel();
            if (!Jenkins.get().hasPermission(Jenkins.ADMINISTER)) {
                return items;
            }
            for (EnginePolicy.Severity severity : EnginePolicy.Severity.values()) {
                items.add(severity.name(), severity.name());
            }
            return items;
        }

        // Bounded static choices; ADMINISTER is required and no state or external resource is accessed.
        @SuppressWarnings("lgtm[jenkins/csrf]")
        public ListBoxModel doFillIncompleteAnalysisItems() {
            ListBoxModel items = new ListBoxModel();
            if (!Jenkins.get().hasPermission(Jenkins.ADMINISTER)) {
                return items;
            }
            items.add("Block the build (recommended)", EnginePolicy.IncompleteAnalysis.BLOCK.cliValue());
            items.add("Report incomplete analysis", EnginePolicy.IncompleteAnalysis.REPORT.cliValue());
            return items;
        }

        @POST
        public FormValidation doCheckMode(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            try {
                EnginePolicy.Mode.parse(value);
                return FormValidation.ok();
            } catch (IllegalArgumentException e) {
                return FormValidation.error(e.getMessage());
            }
        }

        @POST
        public FormValidation doCheckMinimumSeverity(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            try {
                EnginePolicy.Severity.parse(value);
                return FormValidation.ok();
            } catch (IllegalArgumentException e) {
                return FormValidation.error(e.getMessage());
            }
        }

        @POST
        public FormValidation doCheckIncompleteAnalysis(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            try {
                EnginePolicy.IncompleteAnalysis.parse(value);
                return FormValidation.ok();
            } catch (IllegalArgumentException e) {
                return FormValidation.error(e.getMessage());
            }
        }

        @POST
        public FormValidation doCheckBaselineFile(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            try {
                requireOptionalFilename(value, "baseline");
                return FormValidation.ok();
            } catch (IllegalArgumentException e) {
                return FormValidation.error(e.getMessage());
            }
        }

        @POST
        public FormValidation doCheckBaselineSha256(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            return checkDigest(value, "baseline");
        }

        @POST
        public FormValidation doCheckExceptionsFile(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            try {
                requireOptionalFilename(value, "exceptions");
                return FormValidation.ok();
            } catch (IllegalArgumentException e) {
                return FormValidation.error(e.getMessage());
            }
        }

        @POST
        public FormValidation doCheckExceptionsSha256(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            return checkDigest(value, "exceptions");
        }

        private static FormValidation checkDigest(String value, String label) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            if (value == null || value.isBlank() || value.trim().matches("(?i)[0-9a-f]{64}")) {
                return FormValidation.ok();
            }
            return FormValidation.error(label + " SHA-256 must be 64 hexadecimal characters.");
        }
    }
}
