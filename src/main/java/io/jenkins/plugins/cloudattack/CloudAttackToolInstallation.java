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
import java.io.File;
import java.io.IOException;
import java.util.List;
import java.util.Objects;
import jenkins.model.Jenkins;
import net.sf.json.JSONObject;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.StaplerRequest2;
import org.kohsuke.stapler.verb.POST;

/** Administrator-configured CloudAttack Community executable for Jenkins agents. */
public final class CloudAttackToolInstallation extends ToolInstallation
        implements NodeSpecific<CloudAttackToolInstallation> {
    private static final long serialVersionUID = 1L;
    public static final String SUPPORTED_VERSION = "1.1.0";
    public static final int MIN_TIMEOUT_SECONDS = 1;
    public static final int MAX_TIMEOUT_SECONDS = 600;

    private final String expectedVersion;
    private final String expectedSha256;
    private final int timeoutSeconds;

    @DataBoundConstructor
    public CloudAttackToolInstallation(
            String name, String home, String expectedVersion, String expectedSha256, int timeoutSeconds) {
        super(requireName(name), requirePath(home));
        this.expectedVersion = requireVersion(expectedVersion);
        this.expectedSha256 = requireSha256(expectedSha256);
        this.timeoutSeconds = requireTimeout(timeoutSeconds);
    }

    public String getExpectedVersion() {
        return expectedVersion;
    }

    public String getExpectedSha256() {
        return expectedSha256;
    }

    public int getTimeoutSeconds() {
        return timeoutSeconds;
    }

    public boolean hasAutomaticInstallers() {
        return getProperties().stream()
                .filter(InstallSourceProperty.class::isInstance)
                .map(InstallSourceProperty.class::cast)
                .anyMatch(property -> !property.installers.isEmpty());
    }

    @Override
    public CloudAttackToolInstallation forNode(Node node, TaskListener log) throws IOException, InterruptedException {
        if (hasAutomaticInstallers()) {
            throw new IllegalStateException(
                    "Automatic CloudAttack installation is unsupported; provision the CLI manually.");
        }
        return new CloudAttackToolInstallation(
                getName(), translateFor(node, log), expectedVersion, expectedSha256, timeoutSeconds);
    }

    EngineInstallation toEngineInstallation() {
        String installationName = getName();
        String executablePath = getHome();
        if (installationName == null || executablePath == null) {
            throw new IllegalStateException("The configured CloudAttack installation is incomplete.");
        }
        return new EngineInstallation(
                installationName, executablePath, expectedVersion, expectedSha256, timeoutSeconds);
    }

    private static String requireName(String value) {
        if (value == null
                || value.isBlank()
                || value.length() > 80
                || value.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("Installation name must contain 1 to 80 printable characters.");
        }
        return value.trim();
    }

    private static String requirePath(String value) {
        if (value == null
                || value.isBlank()
                || value.length() > 4096
                || value.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("Enter an absolute executable path for the build agent.");
        }
        String path = value.trim();
        if (!isAbsoluteAgentPath(path)) {
            throw new IllegalArgumentException("Engine path must be absolute for the configured agent platform.");
        }
        if (value.indexOf('$') >= 0 || value.indexOf('%') >= 0) {
            throw new IllegalArgumentException("Environment-variable expansion is not supported for engine paths.");
        }
        return path;
    }

    private static boolean isAbsoluteAgentPath(String path) {
        return path.startsWith("/") || path.startsWith("\\\\") || path.matches("(?i)^[A-Z]:[/\\\\].*");
    }

    private static String requireVersion(String value) {
        if (!SUPPORTED_VERSION.equals(value == null ? null : value.trim())) {
            throw new IllegalArgumentException("This plugin version supports CloudAttack Community 1.1.0 only.");
        }
        return SUPPORTED_VERSION;
    }

    private static String requireSha256(String value) {
        String normalized = value == null ? "" : value.trim();
        if (!normalized.matches("(?i)[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Expected executable SHA-256 must be 64 hexadecimal characters.");
        }
        return normalized;
    }

    private static int requireTimeout(int value) {
        if (value < MIN_TIMEOUT_SECONDS || value > MAX_TIMEOUT_SECONDS) {
            throw new IllegalArgumentException("Timeout must be between 1 and 600 seconds.");
        }
        return value;
    }

    @Extension
    public static final class DescriptorImpl extends ToolDescriptor<CloudAttackToolInstallation> {
        public DescriptorImpl() {
            load();
        }

        @Override
        public String getDisplayName() {
            return "CloudAttack Community CLI";
        }

        /** CloudAttack binaries are provisioned by administrators on agents; Jenkins must never install them. */
        @Override
        public List<? extends hudson.tools.ToolInstaller> getDefaultInstallers() {
            return List.of();
        }

        @Override
        public List<hudson.tools.ToolPropertyDescriptor> getPropertyDescriptors() {
            return List.of();
        }

        public CloudAttackToolInstallation findInstallation(String name) {
            if (name == null) {
                return null;
            }
            for (CloudAttackToolInstallation installation : getInstallations()) {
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

        @Override
        public FormValidation doCheckHome(File value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            if (value == null || value.getPath().isBlank()) {
                return FormValidation.error("Enter the approved executable path on the agent.");
            }
            try {
                // File normalizes a Unix agent path when the controller itself is Windows.
                requirePath(value.getPath().replace('\\', '/'));
            } catch (IllegalArgumentException e) {
                return FormValidation.error(e.getMessage());
            }
            return FormValidation.ok("The path will be checked on the assigned agent.");
        }

        @POST
        public FormValidation doCheckExpectedVersion(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            try {
                requireVersion(value);
                return FormValidation.ok("CloudAttack Community 1.1.0");
            } catch (IllegalArgumentException e) {
                return FormValidation.error(e.getMessage());
            }
        }

        @POST
        public FormValidation doCheckExpectedSha256(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            try {
                requireSha256(value);
                return FormValidation.ok("SHA-256 format is valid; the agent executable will be hashed at run time.");
            } catch (IllegalArgumentException e) {
                return FormValidation.error(e.getMessage());
            }
        }

        @POST
        public FormValidation doCheckTimeoutSeconds(@QueryParameter String value) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            try {
                int timeout =
                        Integer.parseInt(Objects.requireNonNullElse(value, "").trim());
                requireTimeout(timeout);
                return FormValidation.ok("Execution timeout is within the supported range.");
            } catch (IllegalArgumentException e) {
                return FormValidation.error("Timeout must be between 1 and 600 seconds.");
            }
        }
    }
}
