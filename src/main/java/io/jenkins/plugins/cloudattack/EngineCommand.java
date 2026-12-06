package io.jenkins.plugins.cloudattack;

import java.util.List;
import java.util.Objects;

/** Typed, fixed-shape CLI arguments for the documented v1.1.0 scan command. */
public final class EngineCommand {
    public enum InputType {
        IAM_JSON("--input", "aws-iam-json"),
        TERRAFORM_PLAN_JSON("--terraform-plan", "terraform-plan");

        private final String flag;
        private final String reportSourceType;

        InputType(String flag, String reportSourceType) {
            this.flag = flag;
            this.reportSourceType = reportSourceType;
        }

        public String reportSourceType() {
            return reportSourceType;
        }
    }

    private final InputType inputType;
    private final WorkspaceRelativePath input;
    private final EngineOutputFormat format;
    private final EnginePolicy policy;

    private EngineCommand(
            InputType inputType, WorkspaceRelativePath input, EngineOutputFormat format, EnginePolicy policy) {
        this.inputType = inputType;
        this.input = input;
        this.format = format;
        this.policy = policy;
    }

    public static EngineCommand scan(
            InputType inputType, WorkspaceRelativePath input, EngineOutputFormat format, EnginePolicy policy) {
        return new EngineCommand(
                Objects.requireNonNull(inputType, "inputType"),
                Objects.requireNonNull(input, "input"),
                Objects.requireNonNull(format, "format"),
                Objects.requireNonNull(policy, "policy"));
    }

    public List<String> arguments(String explicitConfigPath, String baselinePath, String exceptionsPath) {
        List<String> args = new java.util.ArrayList<>(List.of(
                "scan",
                inputType.flag,
                input.value(),
                "--format",
                format.cliValue(),
                "--config",
                requireAgentPath(explicitConfigPath, "config"),
                "--mode",
                policy.mode().cliValue(),
                "--minimum-severity",
                policy.minimumSeverity().cliValue(),
                "--incomplete-analysis",
                policy.incompleteAnalysis().cliValue(),
                "--redact-sensitive=true"));
        appendOptional(args, "--baseline", baselinePath);
        appendOptional(args, "--exceptions", exceptionsPath);
        return List.copyOf(args);
    }

    private static void appendOptional(List<String> args, String flag, String value) {
        if (value != null) {
            args.add(flag);
            args.add(requireAgentPath(value, flag.substring(2)));
        }
    }

    private static String requireAgentPath(String value, String label) {
        if (value == null
                || value.isBlank()
                || value.length() > 4096
                || value.chars().anyMatch(Character::isISOControl)
                || !(value.startsWith("/") || value.startsWith("\\\\") || value.matches("(?i)^[A-Z]:[/\\\\].*"))) {
            throw new IllegalArgumentException("Configured " + label + " path must be absolute on the build agent.");
        }
        return value;
    }

    public InputType inputType() {
        return inputType;
    }

    public WorkspaceRelativePath input() {
        return input;
    }

    public EngineOutputFormat format() {
        return format;
    }

    public EnginePolicy policy() {
        return policy;
    }
}
