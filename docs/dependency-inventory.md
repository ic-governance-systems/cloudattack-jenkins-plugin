# Dependency inventory and advisory review

Assessment date: 2026-12-12. This is an updated dependency inventory after the CAJ8 POM changes; it is not continuous vulnerability monitoring or a guarantee that no unknown vulnerability exists.

## Components and distribution boundaries

| Category | Components | Distribution/qualification treatment |
| --- | --- | --- |
| Plugin runtime extension dependency | None declared | `@Symbol` is provided by Jenkins core. The hosting checker identified the previous Structs dependency as redundant; no other Structs API is used by plugin code. |
| Packaged plugin code | `io.jenkins.plugins:cloudattack` | The HPI contains `WEB-INF/lib/cloudattack.jar`; no separate plugin runtime dependency is declared. |
| Jenkins-provided APIs and runtime | Jenkins core 2.580.3, Stapler, Remoting, servlet APIs and libraries managed by Jenkins | Compile/runtime graph entries supplied by the Jenkins installation; they are not embedded in this HPI. The declared Jenkins minimum is 2.580.3; this plugin was built and qualified with Java 21. |
| Test dependencies | Jenkins Test Harness, Jenkins JUnit plugin, JUnit Jupiter/Vintage and test-only support | Test support is inherited from the Jenkins plugin parent and managed test dependencies; excluded from the HPI and release CycloneDX inventory (`includeTestScope=false`). |
| Build-time tooling | Jenkins plugin parent POM 6.2250.va_d01d559a_209; Jenkins BOM `7499.v83b_a_de8d2a_25`; Git changelist extension 1.13; HPI Maven plugin and compiler, Surefire, SpotBugs and Spotless plugins; CycloneDX Maven plugin 2.9.1 | Build environment only. The changelist extension is declared in `.mvn/extensions.xml`; CycloneDX is invoked by release qualification and is not a project runtime dependency. Versions are managed or pinned in the Maven parent/workflow. |
| Separately installed engine | CloudAttack Community 1.1.0, test source revision `5862f5a61ca865170a2fca8566a32d114ba90e97` | Administrator provisioned separately; used as a pinned test input. It is not a Maven dependency and is not bundled in the HPI. Review the engine's separate license and distribution terms. |

The CAJ6 CycloneDX 1.6 JSON contained 79 resolved components and predates CAJ8. The CAJ8 local CycloneDX 1.6 build produced 78 components; the inspected local HPI manifest has no `Plugin-Dependencies` entry, and its archive contains no scanner executable or engine source. CycloneDX Maven output labels components `required`; it does not preserve Jenkins' provided-vs-packaged boundary precisely enough to use that scope alone as a packaging claim. The release workflow must regenerate the SBOM from the exact committed candidate source and attach its digest to that candidate's provenance.

## Advisory assessment

The Jenkins advisory index and Structs advisory review recorded below describe the earlier CAJ6 dependency graph. CAJ8 removes the direct Structs dependency because plugin code only uses the `@Symbol` annotation supplied by Jenkins core. Recheck current advisories against the exact resolved dependencies before release; no new advisory review is claimed for the BOM update in this source change.

Sources: [Jenkins Security Advisories](https://www.jenkins.io/security/advisory/), [Jenkins 2026-10-28 core advisory](https://www.jenkins.io/security/advisory/2026-10-28/), [Jenkins 2026-11-25 advisory](https://www.jenkins.io/security/advisory/2026-11-25/), [Structs plugin security page](https://plugins.jenkins.io/structs/), [NVD CVE-2024-39458](https://nvd.nist.gov/vuln/detail/CVE-2024-39458), [Apache Maven security reports](https://maven.apache.org/security.html), and [GitHub Advisory Database](https://github.com/advisories).

The CAJ6 review of GitHub Advisory Database/NVD records did not identify a confirmed applicable issue in the resolved plugin runtime dependency. That manual check does not replace a fresh query against OSV, GitHub advisories, NVD and Jenkins advisories for the exact candidate dependency inventory. The repository's Dependabot alerts/security updates and private vulnerability reporting are not confirmed enabled. The owner must configure dependency monitoring and an approved private disclosure route before release.

## Provenance and repository controls

The Maven build uses the official Jenkins public repository and Maven Central; no additional or untrusted repository is configured. CI pins third-party GitHub Actions to reviewed commit SHAs, uses minimum read permissions for candidate build jobs, checks out the engine at the full pinned source SHA, and keeps both engine source and executable outside Maven `target`. Candidate HPI/SBOM attestations require GitHub artifact attestation support, `id-token: write`, and a separate attestation job. The CAJ7 candidate workflow succeeded for source `8ec147cec41edde6098c23a20438db1e96715b43` in run `48970977456`; this evidence does not cover uncommitted CAJ8 changes. The publication job has distinct `contents: write` permission and a protected environment. Repository protection and dependency-monitoring settings have not been changed or independently confirmed.

The CycloneDX inventory is evidence attached to a release candidate, not a signature. SHA-256 checksums detect mismatches against a trusted candidate record but are not publisher signatures. GitHub artifact attestations are intended to provide verifiable workflow provenance; they must be generated and checked for the exact candidate before any publication.
