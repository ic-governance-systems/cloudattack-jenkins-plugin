# CloudAttack Jenkins plugin roadmap

This is an independent Jenkins plugin development track. It does not depend on CA16 container release engineering.

| Milestone | Scope | Status |
| --- | --- | --- |
| CAJ1 | Native Jenkins plugin foundation, fail-closed build step, configuration UI, engine contract, Test Harness, CI and security model | **Complete.** Owner supplied clean verification, HPI inspection and live Jenkins evidence. Initial commit `91a42e6`. |
| CAJ2 | Trusted Community v1.1.0 installation and real CLI execution on assigned agents | **Local qualification passed; milestone incomplete.** Windows full verification now runs all eight agent executor tests with zero skips. Hosted Linux/Windows CI, owner-approved v1.1.0 binary validation and owner live Jenkins scan remain outstanding. |
| CAJ3 | Administrator-controlled security policy, explicit gate modes/severity, baseline and exception trust, incomplete-analysis UX | Recommended next milestone after CAJ2 qualification. |
| CAJ4 | Native Jenkins findings UI and reports | Planned |
| CAJ5 | Cross-platform and remote-agent qualification | Planned; v1.1.0 release assets cover Linux amd64/arm64, Windows amd64 and macOS amd64/arm64, but plugin execution is not qualified on these platforms. |
| CAJ6 | Security hardening and regression testing | Planned |
| CAJ7 | HPI packaging and distribution qualification | Planned |
| CAJ8 | Official Jenkins hosting request, licensing review and release permissions | Pending formal approval; do not submit yet |
| CAJ9 | Official publication and adoption | Planned; requires prior hosting and release approval |

## Evidence and outstanding acceptance

CAJ1 owner evidence dated 2026-12-05: Java 21 `mvn -B clean verify` succeeded; 13 reported tests (12 passed, 1 skipped, zero failures/errors); owner-reported HPI was 16,312 bytes with SHA-256 `FA6A06B147E11F43E977FFEFC5984A749EBBC5150D4139346D63BEAD295A4236`; live Jenkins confirmed plugin load, native step/UI, validation, configuration persistence, and fail-closed execution. `InjectedTest.testProperties(URL)[1]` was skipped because `No properties file found - skipping test`. See `docs/development.md` for exact evidence.

CAJ2 implementation uses Jenkins Launcher and FilePath, rejects the built-in controller, selects an administrator-managed engine, checks v1.1.0 version/checksum, validates agent workspace inputs, bounds timeout and stdout capture, propagates cancellation, parses JSON schema 1.2, and fails closed on invalid output, incomplete analysis or blocked gate. The Windows Jenkins test agent runs a JDK-packaged Java fixture; Linux retains its executable fixture. Both are synthetic adapter fixtures, not CloudAttack scans. Local Windows `mvn -B clean verify` passed with 24 tests reported: 23 passed, 0 failures, 0 errors, and 1 Jenkins-generated properties test skipped. All 8 executor tests ran. SpotBugs reported zero findings and Spotless passed.

CAJ2 remaining acceptance: run the configured GitHub Actions matrix on both `ubuntu-latest` and `windows-latest`; obtain the owner-approved Community v1.1.0 executable and verify its release SHA-256 and available provenance; run synthetic valid IAM, excessive IAM, Terraform plan, malformed-input and incomplete-analysis cases against that actual binary; and complete the owner live demonstration using an isolated authenticated localhost Jenkins controller and separate local agent with zero controller executors. The executable is not present here; no binary has been downloaded or executed. The Windows local HPI was inspected: ID `cloudattack`, version `0.1.0-SNAPSHOT`, minimum Jenkins `2.568.3`, MIT plugin metadata, dependency `structs:362.va_b_695ef4fdf9`, plugin JAR and Jelly/license resources present, and no CloudAttack engine source or binary. See `docs/development.md` for local evidence and exact owner instructions.

The existing CAJ1 live Jenkins demonstration is accepted and is not repeated here. No engine source or executable is bundled. CAJ2 is not complete until hosted CI and the actual owner runtime demonstration pass. No hosting request, Update Center publication, release tag or remote Git operation is part of these milestones.
