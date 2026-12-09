package io.jenkins.plugins.cloudattack;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.Properties;

/** Java-only synthetic scanner entry point packaged as a Windows executable for Jenkins agent tests. */
public final class WindowsFixtureMain {
    private static final int MAX_REPORT_BYTES = 16 * 1024 * 1024;

    private WindowsFixtureMain() {}

    public static void main(String[] args) {
        int exitCode;
        try {
            exitCode = run(args);
        } catch (Exception e) {
            exitCode = 2;
        }
        System.exit(exitCode);
    }

    private static int run(String[] args) throws IOException, InterruptedException {
        Properties config = new Properties();
        Path fixtureProperties = Path.of(".cloudattack-fixture.properties");
        if (Files.isRegularFile(fixtureProperties)) {
            try (var input = Files.newInputStream(fixtureProperties)) {
                config.load(input);
            }
        }
        String mode = config.getProperty("mode", "valid");
        if (args.length == 1 && "version".equals(args[0])) {
            if ("sleep-version".equals(mode)) {
                Files.writeString(Path.of(".cloudattack-version-started"), "started", StandardCharsets.UTF_8);
                Thread.sleep(30_000);
            }
            System.out.printf(
                    "cloudattack version %s (revision fixture-revision, built fixture-build-date)%n",
                    config.getProperty("version", "1.1.0"));
            return 0;
        }
        if (!validScanArguments(args, config)) {
            return 9;
        }
        Path root = Path.of("").toRealPath();
        Path input = root.resolve(args[2]).normalize();
        if (!input.startsWith(root)
                || !Files.isRegularFile(input)
                || !input.toRealPath().startsWith(root)) {
            return 10;
        }

        int exitCode = Integer.parseInt(config.getProperty("exitCode", "0"));
        switch (mode) {
            case "error", "unexpected" -> {
                return exitCode;
            }
            case "malformed" -> System.out.println("not-json");
            case "too-large" -> writeExcessiveReport();
            case "sleep-scan" -> {
                Files.writeString(Path.of(".cloudattack-scan-started"), "started", StandardCharsets.UTF_8);
                Thread.sleep(30_000);
            }
            case "barrier-scan" -> {
                Files.writeString(Path.of(".cloudattack-scan-started"), "started", StandardCharsets.UTF_8);
                Path release = Path.of(".cloudattack-scan-release");
                long deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
                while (!Files.exists(release) && System.nanoTime() < deadline) {
                    Thread.sleep(25);
                }
                if (!Files.exists(release)) {
                    return 14;
                }
                System.out.println(report(args[1], config));
            }
            default -> System.out.println(report(args[1], config));
        }
        System.err.println("FIXTURE_RAW_STDERR_SHOULD_NOT_APPEAR");
        return exitCode;
    }

    private static boolean validScanArguments(String[] args, Properties config) throws IOException {
        if (args.length < 14
                || !"scan".equals(args[0])
                || (!("--input".equals(args[1]) || "--terraform-plan".equals(args[1])))
                || !"--format".equals(args[3])
                || !"json".equals(args[4])
                || !"--config".equals(args[5])
                || !"--mode".equals(args[7])
                || !"--minimum-severity".equals(args[9])
                || !"--incomplete-analysis".equals(args[11])
                || !"--redact-sensitive=true".equals(args[13])) {
            return false;
        }
        Path configFile = Path.of(args[6]);
        if (!configFile.isAbsolute()
                || !Files.isRegularFile(configFile)
                || !"version: 1"
                        .equals(Files.readString(configFile, StandardCharsets.UTF_8)
                                .trim())
                || !config.getProperty("gateMode", "report-only").equals(args[8])
                || !config.getProperty("minimumSeverity", "HIGH").equalsIgnoreCase(args[10])
                || !config.getProperty("incompletePolicy", "block").equals(args[12])) {
            return false;
        }
        for (int i = 14; i < args.length; i += 2) {
            if (i + 1 >= args.length
                    || (!("--baseline".equals(args[i]) || "--exceptions".equals(args[i])))
                    || !Path.of(args[i + 1]).isAbsolute()
                    || !Files.isRegularFile(Path.of(args[i + 1]))) {
                return false;
            }
        }
        return true;
    }

    private static String report(String inputFlag, Properties config) {
        int findings = Integer.parseInt(config.getProperty("findings", "0"));
        StringBuilder findingsJson = new StringBuilder("[");
        for (int index = 0; index < findings; index++) {
            if (index > 0) {
                findingsJson.append(',');
            }
            String outcome = "blocked".equals(config.getProperty("decision", "passed")) ? "blocked" : "non_blocking";
            String severity = index == 0 ? "CRITICAL" : "HIGH";
            String title = index == 0
                    ? "Synthetic <script>alert('x')</script> arn:aws:iam::123456789012:role/admin"
                    : "Synthetic secondary finding for filter validation";
            findingsJson
                    .append("{\"id\":\"synthetic-fixture\",\"severity\":\"")
                    .append(severity)
                    .append("\",\"title\":\"")
                    .append(title)
                    .append("\",")
                    .append("\"rule_id\":\"synthetic-fixture\",\"finding_id\":\"synthetic-finding-")
                    .append(index)
                    .append("\",\"identity_status\":\"stable\",\"change_classification\":\"")
                    .append(index == 0 ? "introduced" : "unchanged")
                    .append("\",")
                    .append("\"risk_impact\":\"")
                    .append(index == 0 ? "materially_worsened" : "unchanged")
                    .append("\",\"gate_outcome\":\"")
                    .append(outcome)
                    .append(
                            "\",\"remediation\":\"Rotate password=top-secret-value and review arn:aws:iam::123456789012:role/admin ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.\"}");
        }
        findingsJson.append(']');
        String sourceType = "--input".equals(inputFlag) ? "aws-iam-json" : "terraform-plan";
        int criticalCount = findings == 0 ? 0 : 1;
        int highCount = Math.max(0, findings - 1);
        if ("contradictory".equals(config.getProperty("mode"))) {
            highCount++;
        }
        String decision = config.getProperty("decision", "passed");
        int blockedFindings = "blocked".equals(decision) ? findings : 0;
        return "{\"schema_version\":\"1.2\",\"tool\":{\"name\":\"cloudattack\",\"edition\":\"community\",\"version\":\"1.1.0\"},"
                + "\"scan\":{\"source_type\":\"" + sourceType + "\"},\"summary\":{\"total\":" + findings
                + ",\"critical\":" + criticalCount + ",\"high\":" + highCount + ",\"medium\":0,\"low\":0},\"findings\":"
                + findingsJson + ",\"analysis\":{\"status\":\""
                + config.getProperty("analysis", "complete") + "\"},\"gate\":{\"mode\":\""
                + config.getProperty("gateMode", "report-only") + "\",\"minimum_severity\":\""
                + config.getProperty("minimumSeverity", "HIGH") + "\",\"incomplete_analysis\":\""
                + config.getProperty("incompletePolicy", "block") + "\",\"decision\":\""
                + decision + "\",\"blocked_findings\":" + blockedFindings
                + "},\"compatibility\":{\"engine_version\":\"1.1.0\",\"report_schema\":\"1.2\"},"
                + "\"privacy\":{\"sensitive_values_redacted\":true}}";
    }

    private static void writeExcessiveReport() throws IOException {
        byte[] buffer = new byte[32 * 1024];
        Arrays.fill(buffer, (byte) 'x');
        int remaining = MAX_REPORT_BYTES + 1;
        while (remaining > 0) {
            int length = Math.min(buffer.length, remaining);
            System.out.write(buffer, 0, length);
            remaining -= length;
        }
        System.out.flush();
    }
}
