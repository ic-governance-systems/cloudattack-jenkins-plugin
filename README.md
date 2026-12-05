# CloudAttack Security for Jenkins

Native Jenkins plugin foundation for CloudAttack Community. The CAJ1 build step registers in Freestyle and Pipeline-capable Jenkins UI, validates a workspace-relative input path, and then fails closed with an explicit message. It does not run a security scan. Real engine execution is planned for CAJ2.

## Compatibility

- Minimum Jenkins: 2.568.3 LTS.
- Plugin development and compilation: Java 21.
- Jenkins controller and agent runtime: Java 21 or 25, supported by the selected Jenkins baseline.
- Maven: 3.9.6 or newer; this project uses the pinned Jenkins plugin parent 6.2250.va_d01d559a_209 and dependency BOM 7237.v5071b_f4589f1.

The baseline follows current Jenkins LTS and plugin development guidance. Recheck the Jenkins hosting baseline before release qualification.

## Licence separation

This plugin is MIT licensed. CloudAttack Community is separately distributed under its own licence. The engine source and executable are not copied or bundled in the HPI. Formal Jenkins hosting and licensing approval remains pending.

## Build

Use Java 21 and Maven 3.9.6 or newer:

    mvn -B clean verify

The installable HPI, when the build succeeds, is written to target/cloudattack.hpi. CI runs verification and uploads the HPI and test reports. CI does not publish releases.

## Foundation behavior

Add the “CloudAttack Security (foundation only)” build step to a Freestyle job. The input field accepts only a workspace-relative path. A build invoking the step fails and logs that no security scan was performed. This is deliberate: a successful build must never be mistaken for a successful scan before CAJ2 exists.

The descriptor also carries the future Pipeline symbol cloudAttack. The step does not accept an executable path, URL, command string, or credentials.

## Local Jenkins demonstration

See docs/development.md for isolated local controller instructions. No Jenkins instance was launched or modified during CAJ1 setup.

## Roadmap and limitations

See docs/roadmap.md and docs/engine-integration.md. CAJ1 provides the native extension, configuration, trust-boundary documentation, and an execution interface. It does not execute CloudAttack, evaluate policy, gate builds on findings, publish reports, or establish hosting approval.
