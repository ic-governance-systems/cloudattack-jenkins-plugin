package io.jenkins.plugins.cloudattack;

import java.util.List;
import java.util.Objects;

/** Typed CLI arguments; an executable is intentionally resolved elsewhere. */
public final class EngineCommand {
    public enum InputType {
        IAM_JSON("--input"),
        TERRAFORM_PLAN_JSON("--terraform-plan");

        private final String flag;

        InputType(String flag) {
            this.flag = flag;
        }
    }

    private final List<String> arguments;

    private EngineCommand(List<String> arguments) {
        this.arguments = List.copyOf(arguments);
    }

    public static EngineCommand scan(InputType inputType, WorkspaceRelativePath input, EngineOutputFormat format) {
        Objects.requireNonNull(inputType, "inputType");
        Objects.requireNonNull(input, "input");
        Objects.requireNonNull(format, "format");
        return new EngineCommand(List.of("scan", inputType.flag, input.value(), "--format", format.cliValue()));
    }

    public List<String> arguments() {
        return arguments;
    }
}
