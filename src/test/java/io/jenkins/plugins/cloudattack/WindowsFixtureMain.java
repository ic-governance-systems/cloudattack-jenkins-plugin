package io.jenkins.plugins.cloudattack;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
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
        try (var input = Files.newInputStream(Path.of(".cloudattack-fixture.properties"))) {
            config.load(input);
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
        if (!validScanArguments(args)) {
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
            case "sleep-scan" -> Thread.sleep(30_000);
            default -> System.out.println(report(args[1], config));
        }
        System.err.println("FIXTURE_RAW_STDERR_SHOULD_NOT_APPEAR");
        return exitCode;
    }

    private static boolean validScanArguments(String[] args) {
        return args.length == 8
                && "scan".equals(args[0])
                && ("--input".equals(args[1]) || "--terraform-plan".equals(args[1]))
                && "--format".equals(args[3])
                && "json".equals(args[4])
                && "--incomplete-analysis".equals(args[5])
                && "block".equals(args[6])
                && "--redact-sensitive=true".equals(args[7]);
    }

    private static String report(String inputFlag, Properties config) {
        int findings = Integer.parseInt(config.getProperty("findings", "0"));
        String findingsJson = findings == 0 ? "[]" : "[{\"id\":\"synthetic-fixture\"}]";
        String sourceType = "--input".equals(inputFlag) ? "aws-iam-json" : "terraform-plan";
        return "{\"schema_version\":\"1.2\",\"tool\":{\"name\":\"cloudattack\",\"edition\":\"community\",\"version\":\"1.1.0\"},"
                + "\"scan\":{\"source_type\":\"" + sourceType + "\"},\"summary\":{\"total\":" + findings
                + "},\"findings\":" + findingsJson + ",\"analysis\":{\"status\":\""
                + config.getProperty("analysis", "complete") + "\"},\"gate\":{\"mode\":\""
                + config.getProperty("gateMode", "report-only") + "\",\"decision\":\""
                + config.getProperty("decision", "passed")
                + "\"},\"compatibility\":{\"engine_version\":\"1.1.0\",\"report_schema\":\"1.2\"},"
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
