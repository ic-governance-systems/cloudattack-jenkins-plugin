# Contributing

Use Java 21 and Maven 3.9.6 or newer. Read docs/development.md, docs/security-model.md, and docs/engine-integration.md before changing execution or report handling.

Run mvn -B clean verify before submitting changes. Keep tests in the Jenkins Test Harness for Jenkins-facing behavior; unit tests may cover isolated validation and immutable value objects.

Do not copy CloudAttack Community source into this repository or bundle an engine executable. Do not add telemetry, cloud credential requirements, controller-side scanner execution, arbitrary executable paths, or automatic binary downloads. Preserve the fail-closed foundation behavior until the CAJ2 execution implementation is reviewed and tested.

Use small, reviewable changes and explain security implications in the pull request. Do not publish artifacts or request Jenkins hosting approval from this repository workflow.
