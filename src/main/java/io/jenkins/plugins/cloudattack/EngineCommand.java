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

    private EngineCommand(InputType inputType, WorkspaceRelativePath input, EngineOutputFormat format) {
        this.inputType = inputType;
        this.input = input;
        this.format = format;
    }

    public static EngineCommand scan(InputType inputType, WorkspaceRelativePath input, EngineOutputFormat format) {
        return new EngineCommand(
                Objects.requireNonNull(inputType, "inputType"),
                Objects.requireNonNull(input, "input"),
                Objects.requireNonNull(format, "format"));
    }

    public List<String> arguments() {
        return List.of(
                "scan",
                inputType.flag,
                input.value(),
                "--format",
                format.cliValue(),
                "--incomplete-analysis",
                "block",
                "--redact-sensitive=true");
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
}
