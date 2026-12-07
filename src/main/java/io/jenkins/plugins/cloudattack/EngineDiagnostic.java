package io.jenkins.plugins.cloudattack;

import java.util.Locale;

/** Maps raw engine stderr to fixed safe diagnostic codes without retaining paths or policy contents. */
final class EngineDiagnostic {
    private EngineDiagnostic() {}

    static String classify(String diagnostic) {
        String normalized = diagnostic == null ? "" : diagnostic.toLowerCase(Locale.ROOT);
        if (normalized.contains("expired at the evaluation time")) {
            return "expired-exception";
        }
        if (normalized.contains("exception file must be version 1 json")
                || normalized.contains("invalid expiry for exception")) {
            return "invalid-exception-file";
        }
        if (normalized.contains("baseline is malformed")
                || normalized.contains("baseline schema")
                || normalized.contains("baseline compatibility")) {
            return "invalid-baseline-file";
        }
        if (normalized.contains("invalid gate configuration")
                || normalized.contains("failed to evaluate security gate")
                || normalized.contains("failed to evaluate baseline findings")) {
            return "policy-rejected";
        }
        if (normalized.contains("failed to read file")) {
            return "engine-file-error";
        }
        if (normalized.contains("failed to parse input")) {
            return "invalid-input";
        }
        return "engine-rejected-request";
    }
}
