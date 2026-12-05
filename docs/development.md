# Development

## Toolchain and compatibility

- Minimum supported Jenkins baseline: 2.568.3 LTS.
- Java: 21 for development and compilation; Java 21 or 25 for the Jenkins controller and build agents.
- Maven: 3.9.6 or newer. The project was authored against Maven 3.9.9.
- Jenkins plugin parent: org.jenkins-ci.plugins:plugin:6.2250.va_d01d559a_209.
- Jenkins dependency BOM: io.jenkins.tools.bom:bom-2.568.x:7237.v5071b_f4589f1.
- Engine integration target: separately distributed CloudAttack Community v1.1.0.

The selected current LTS baseline and Java 21 runtime align with Jenkins developer guidance. The parent POM pins plugin build conventions; the BOM aligns Jenkins plugin APIs. Recheck the supported LTS, parent and BOM together before release. No dependency override is intended.

The artifact ID cloudattack was checked against the official Jenkins Update Center index on 2026-12-05 and no existing plugin entry was found. Recheck before any hosting request because the index changes over time.

## Verify

    mvn -B clean verify

The Maven verification lifecycle compiles, runs unit and Jenkins Test Harness tests, performs parent-managed static checks, and packages target/cloudattack.hpi when successful.

## Local Jenkins demonstration

Use a separate development controller created by the Maven HPI run goal. Do not point these commands at an existing Jenkins service.

1. With Java 21 and Maven installed, run from this repository:

       mvn -Dhudson.Main.development=false hpi:run -Dhost=127.0.0.1 -Dport=8080

2. Complete the local Jenkins setup wizard and create a local administrator account. Keep the controller bound to loopback.
3. Open http://127.0.0.1:8080 and confirm the installed plugins list contains CloudAttack Security.
4. Create a Freestyle project. In Build Steps, choose “CloudAttack Security (foundation only)”.
5. Enter a relative path such as plans/current.json and save the job.
6. Reopen Configure and confirm the path remains plans/current.json.
7. Run the job. It must fail with a message that no security scan was performed.
8. Stop the development controller with Ctrl+C.

The owner supplied live demonstration evidence dated 2026-12-05. Jenkins started, the plugin loaded as CloudAttack Security 0.1.0-SNAPSHOT, the Freestyle build step and Jelly configuration appeared, empty input validation worked, and configuration persisted. The step executed and failed with “CloudAttack scan unavailable. The build is failing closed; no security scan was performed.” This is a CAJ1 foundation demonstration; it did not run the CloudAttack engine. Do not treat these instructions as a CAJ2 real-scan demonstration.

## CAJ1 qualification evidence

Owner-provided `mvn -B clean verify` evidence on Java 21 reported BUILD SUCCESS. Surefire reported 13 tests total: 12 passed, 1 skipped, zero failures and zero errors. The skipped case was `InjectedTest.testProperties(URL)[1]`; its recorded assumption was “No properties file found - skipping test”. The Jenkins configuration round-trip test passed.

The owner-reported HPI was `target/cloudattack.hpi`, 16,312 bytes, SHA-256 `FA6A06B147E11F43E977FFEFC5984A749EBBC5150D4139346D63BEAD295A4236`. The packaged HPI was inspected: plugin ID `cloudattack`, version `0.1.0-SNAPSHOT`, minimum Jenkins `2.568.3`, MIT plugin license metadata, dependency metadata for `structs`, Jelly configuration and help resources, and an embedded `cloudattack.jar` containing plugin classes only. No CloudAttack engine binary or source was bundled. The plugin JAR contains MIT `META-INF/LICENSE` and `META-INF/NOTICE` entries.

After correcting inherited SCM metadata to identify this repository, an artifact-only Maven package produced a 16,375-byte HPI with SHA-256 `4BE847D67C9BDD041424A75754263079B564A8F6F0E86066BDA0B2147EC56F35`. That packaging command skipped tests; the test evidence above is the owner-provided clean verification of the CAJ1 source. A subsequent sandbox clean attempt could not remove `target/` due Windows access denial, and a clean compile attempt failed at test compilation while resolving main classes. These local sandbox failures are not recorded as a passing verification.

## Tool inventory recorded for CAJ1

Windows 11 x64; Java 21.0.13 is installed at C:/Program Files/Microsoft/jdk-21.0.13.103-hotspot, while the default PATH still selects Zulu Java 17.0.13; Maven 3.9.9; Git 2.56.0.windows.4; Docker CLI 29.1.1. Docker CLI could not connect to a local daemon. The owner started a local development Jenkins controller for the recorded demonstration. Jenkins HPI plugin 3.1841.va_2f3e25d3a_5f is supplied through the Maven parent. No system-wide tools were installed during this work.
