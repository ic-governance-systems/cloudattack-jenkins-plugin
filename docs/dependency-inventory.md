# Dependency inventory and advisory review

Assessment date: 2026-12-09. This is a point-in-time review for CAJ7; it is not continuous vulnerability monitoring or a guarantee that no unknown vulnerability exists.

## Components and distribution boundaries

| Category | Components | Distribution/qualification treatment |
| --- | --- | --- |
| Plugin runtime extension dependency | `org.jenkins-ci.plugins:structs:362.va_b_695ef4fdf9` | Declared in the HPI manifest as a required Jenkins plugin. Install separately through a trusted Update Center or transfer its separately verified HPI for offline installations. |
| Packaged plugin code | `io.jenkins.plugins:cloudattack` | The HPI contains `WEB-INF/lib/cloudattack.jar`; the inspected HPI did not contain other `WEB-INF/lib` dependencies. |
| Jenkins-provided APIs and runtime | Jenkins core 2.580.3, Stapler, Remoting, servlet APIs and libraries managed by Jenkins | Compile/runtime graph entries supplied by the Jenkins installation; they are not embedded in this HPI. The declared Jenkins minimum is 2.580.3; this plugin was built and qualified with Java 21. |
| Test dependencies | Jenkins Test Harness, Jenkins JUnit plugin, JUnit Jupiter/Vintage and test-only support | Test scope only; excluded from the HPI and release CycloneDX inventory (`includeTestScope=false`). |
| Build-time tooling | Jenkins plugin parent POM 6.2250.va_d01d559a_209; HPI Maven plugin 3.1841.va_2f3e25d3a_5f; compiler, Surefire, SpotBugs and Spotless plugins; CycloneDX Maven plugin 2.9.1 | Build environment only. The CycloneDX plugin is invoked by release qualification and is not a project runtime dependency. Versions are managed or pinned in the Maven parent/workflow. |
| Separately installed engine | CloudAttack Community 1.1.0, test source revision `5862f5a61ca865170a2fca8566a32d114ba90e97` | Administrator provisioned separately; used as a pinned test input. It is not a Maven dependency and is not bundled in the HPI. Review the engine's separate license and distribution terms. |

The CycloneDX 1.6 JSON generated for the CAJ6 baseline contains 79 resolved components. CycloneDX Maven output labels these components `required`; it does not preserve Jenkins' provided-vs-packaged boundary precisely enough to use that scope alone as a packaging claim. The HPI manifest and archive inspection are the source for the actual plugin dependency and embedded-content statements above. A release workflow must regenerate the SBOM from the exact candidate source and attach its digest to that candidate's provenance.

## Advisory assessment

The Jenkins advisory index was reviewed on 2026-12-09; its latest listed advisory was dated 2026-11-25. The Jenkins 2026-10-28 core advisory lists LTS through 2.580.1 as affected and 2.580.2 as fixed; the plugin qualification baseline is 2.580.3. Structs CVE-2024-39458 affects `337.v1b_04ea_4df7c8` and earlier; the required `362.va_b_695ef4fdf9` is later. No Jenkins advisory for CloudAttack or Structs appeared on the reviewed advisory index. The source review found no confirmed plugin-specific vulnerability.

Sources: [Jenkins Security Advisories](https://www.jenkins.io/security/advisory/), [Jenkins 2026-10-28 core advisory](https://www.jenkins.io/security/advisory/2026-10-28/), [Jenkins 2026-11-25 advisory](https://www.jenkins.io/security/advisory/2026-11-25/), [Structs plugin security page](https://plugins.jenkins.io/structs/), [NVD CVE-2024-39458](https://nvd.nist.gov/vuln/detail/CVE-2024-39458), [Apache Maven security reports](https://maven.apache.org/security.html), and [GitHub Advisory Database](https://github.com/advisories).

The CAJ6 review of GitHub Advisory Database/NVD records did not identify a confirmed applicable issue in the resolved plugin runtime dependency. That manual check does not replace a fresh query against OSV, GitHub advisories, NVD and Jenkins advisories for the exact candidate dependency inventory. The repository's Dependabot alerts/security updates and private vulnerability reporting are not confirmed enabled. The owner must configure dependency monitoring and an approved private disclosure route before release.

## Provenance and repository controls

The Maven build uses the official Jenkins public repository and Maven Central; no additional or untrusted repository is configured. CI pins third-party GitHub Actions to reviewed commit SHAs, uses minimum read permissions for candidate build jobs, checks out the engine at the full pinned source SHA, and keeps both engine source and executable outside Maven `target`. Candidate HPI/SBOM attestations require GitHub artifact attestation support, `id-token: write`, and a separate attestation job. The publication job has distinct `contents: write` permission and a protected environment. The workflows have not yet run for CAJ7 and repository protection/settings have not been changed.

The CycloneDX inventory is evidence attached to a release candidate, not a signature. SHA-256 checksums detect mismatches against a trusted candidate record but are not publisher signatures. GitHub artifact attestations are intended to provide verifiable workflow provenance; they must be generated and checked for the exact candidate before any publication.
