package io.jenkins.plugins.cloudattack;

/** Structured output formats supported by CloudAttack Community v1.1.0. */
public enum EngineOutputFormat {
    TEXT("text"),
    JSON("json"),
    SARIF("sarif");

    private final String cliValue;

    EngineOutputFormat(String cliValue) {
        this.cliValue = cliValue;
    }

    public String cliValue() {
        return cliValue;
    }
}
