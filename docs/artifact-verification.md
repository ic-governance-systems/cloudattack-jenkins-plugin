# Release artifact verification

The release bundle contains:

- `cloudattack.hpi` — the canonical Ubuntu-produced Jenkins plugin.
- `SHA256SUMS` — SHA-256 checksums for the HPI, SBOM, provenance JSON and release notes.
- `cloudattack-sbom.json` — CycloneDX 1.6 inventory for the exact candidate build.
- `build-provenance.json` — source SHA, version, HPI digest/size, Jenkins and Java baselines, runtime plugin dependency inventory and engine compatibility pin.
- `release-notes.md` — the notes attached to that exact version.

Windows CI also qualifies and uploads its HPI/report artifact; the Ubuntu HPI is the canonical release candidate. Do not substitute the Windows-built HPI during publication.

## Check the checksum

On Linux:

```bash
sha256sum --check SHA256SUMS
```

On Windows PowerShell:

```powershell
Get-FileHash .\cloudattack.hpi -Algorithm SHA256
```

Compare the result with `SHA256SUMS` and the HPI SHA-256 recorded in `build-provenance.json` and the approved candidate run. A checksum only detects byte changes relative to a trusted copy; it is not a cryptographic publisher signature.

## Verify GitHub artifact attestations

When the candidate workflow has run and the repository supports artifact attestations, verify the HPI and SBOM against the repository and signer workflow:

```text
gh attestation verify cloudattack.hpi --repo ic-governance-systems/cloudattack-jenkins-plugin --signer-workflow ic-governance-systems/cloudattack-jenkins-plugin/.github/workflows/release-candidate.yml
gh attestation verify cloudattack-sbom.json --repo ic-governance-systems/cloudattack-jenkins-plugin --signer-workflow ic-governance-systems/cloudattack-jenkins-plugin/.github/workflows/release-candidate.yml --predicate-type https://cyclonedx.org/bom
```

Check that the attested subject digest matches the downloaded bytes and that the verified source commit, workflow, repository and version match the approved candidate. The release workflow repeats these checks before and after the protected publication approval. Do not treat `build-provenance.json` alone as signed evidence.

The CAJ6 HPI and SBOM are local qualification artifacts, not GitHub-attested release artifacts. Hosted CAJ6 HPI/Surefire artifact payloads were not downloadable to the workspace identity; only run/job and artifact metadata were available. See [the roadmap](roadmap.md) for exact CAJ6 artifact IDs, sizes and digests.
