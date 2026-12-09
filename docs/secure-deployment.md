# Secure deployment guidance

## Jenkins authorization

- Keep Jenkins core and all installed plugins on current patched releases.
- Restrict **Manage Jenkins** and global CloudAttack tool/policy configuration to administrators.
- Limit job `Configure` permission to trusted users. Configure access permits changing the selected named policy or removing the scanner step.
- Use protected job definitions and review changes to security-sensitive build steps.
- Require `Item.READ` for report visibility; the CloudAttack build/project reports and JSON/SARIF endpoints use the same permission.

## Agents and trusted files

- Run scans only on dedicated, trusted agents; the controller is rejected.
- Provision the pinned/approved engine manually into an administrator-owned directory. Give the agent identity read/execute access and ordinary job identities no write access.
- Store baseline and exception files in an administrator-owned policy directory with read-only access for the agent service account.
- Do not share these agents or workspaces with untrusted builds. A compromised agent can forge reports and access files available to its OS identity.
- Keep the agent service environment minimal. Do not bind cloud credentials to scan jobs unless required; scanner subprocesses inherit the build/agent environment.
- Set Jenkins executor limits and OS CPU/memory/process/disk quotas. Plugin per-report bounds do not cap total concurrent scanner resource use.

## Recovery and retention

Jenkins owns report persistence and build retention. Back up Jenkins build records according to the controller's normal backup policy. Build deletion and retention remove associated reports. A disconnected agent may retain a scanner process until the host or service supervisor terminates it; Jenkins reconnect does not resume an interrupted scan.

## Remaining deployment risk

Path checks and SHA-256 verification do not remove the time-of-check/time-of-use window if an attacker can write the trusted directory or same workspace. Protect OS ACLs and isolate agent identities. Jenkins job configuration remains a policy enforcement boundary; the plugin does not require every job to run a scanner or a minimum policy.
