# CloudAttack Jenkins report exports

The plugin exports reports from the safe fields retained with a Jenkins build. These are plugin-generated projections, not copies of the engine report and not replacements for the CloudAttack Community schema 1.2 output. The plugin does not retain the original JSON.

## Data sources and safety

| Field group | Source | Handling |
| --- | --- | --- |
| Engine version, analysis completeness, gate mode, minimum severity, gate decision, finding totals and severity totals | Validated CloudAttack v1.1.0 JSON report schema 1.2 | Required values checked against selected policy and report consistency constraints |
| Finding severity and title | Validated engine finding | Severity must be Critical, High, Medium or Low; text is length-limited, normalized and redacted |
| Rule ID and stable finding ID | Validated engine finding | Restricted identifier syntax; stable ID retained only when the engine marks identity stable and the value passes the plugin safety check |
| Remediation, change classification, risk impact and gate outcome | Validated engine finding | Bounded text and accepted enum values; not inferred when absent or unknown |
| Build number, timestamps, selected policy name, input type, execution status and diagnostic code | Jenkins/plugin | Added by the plugin; diagnostic codes are fixed sanitized identifiers |

The plugin does not store source input or scope paths, Terraform plan or IAM inventory content, resource addresses, source locations, engine provenance, content digests, arbitrary evidence, raw scanner stdout/stderr, executable or policy paths, credentials, or secret values. Display text is additionally redacted for common secret assignments, AWS ARNs/account IDs, access-key patterns, URL credentials and common GitHub, GitLab and Slack token formats. Jenkins Jelly escapes text rather than rendering it as HTML. This heuristic redaction is not exhaustive and supplements the engine's redaction contract.

Analysis statuses are engine values `complete` and `incomplete`. Execution statuses are plugin values `RUNNING`, `COMPLETE`, `GATE_BLOCKED`, `INCOMPLETE`, `ERROR`, `TIMED_OUT`, and `NOT_RUN`. A complete report with zero findings has `finding_count: 0` and a passed gate; when a build has no stored report, the project page says **No CloudAttack report available** because report absence alone does not prove no scan was attempted. An execution failure is never represented as zero findings. A complete gate-blocked report remains a valid assessment but its Jenkins build fails. Incomplete reports and scanner/configuration errors are not complete assessments.

The parser rejects reports exceeding 5,000 findings, JSON nesting deeper than 64, malformed UTF-8, contradictory severity/gate totals, unsupported required fields or enums, invalid identity data, and wrong engine/schema/policy identities. Up to 100 finding details per scan and 20 scans per build are retained. Engine totals remain visible with an omitted count when details exceed storage limits. Standard Jenkins build deletion and retention remove the action with the build.

## Plugin JSON: `cloudattack-jenkins-report/v1`

The JSON document has these top-level fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `schema` | string | Constant `cloudattack-jenkins-report/v1` |
| `build_number` | integer | Jenkins build number |
| `omitted_scan_count` | integer | Additional scan attempts beyond the 20-record retention limit |
| `scans` | array | One record per retained CloudAttack build step |

Each scan contains:

| Field | Type | Meaning |
| --- | --- | --- |
| `execution_status` | string | Plugin execution state listed above |
| `started_at`, `finished_at` | string | ISO-8601 UTC timestamps; `finished_at` is empty while unfinished or if no finish time was recorded |
| `input_type` | string | Selected input kind (`IAM_JSON` or `TERRAFORM_PLAN_JSON`); not the path or content |
| `policy` | string | Safe selected policy name |
| `engine_version` | string | Validated engine version; empty if no valid report was produced |
| `analysis_status` | string | Validated engine completeness; empty if unavailable |
| `gate_mode`, `minimum_severity`, `gate_decision` | string | Validated selected engine gate values; empty if unavailable |
| `diagnostic_code` | string | Fixed plugin diagnostic identifier; never raw engine error text |
| `finding_count` | integer | Engine-reported total for a validated report |
| `omitted_finding_count` | integer | Details omitted from retained records due to the 100-finding limit |
| `severity_counts` | object | Validated engine totals for `critical`, `high`, `medium` and `low` |
| `findings` | array | Up to 100 safe finding projections |

Each finding contains `rule_id`, `stable_finding_id`, `severity`, `title`, `change_classification`, `risk_impact`, `gate_outcome`, and `remediation`. Missing or unsafe optional values are empty strings. The plugin does not infer unavailable classifications. Exception expiry is not in the v1.1.0 finding-report contract; the export may show an engine-supplied `excepted` outcome but does not claim an expiry date. When expiry or another policy error prevents a valid engine report, the scan record is an error with a sanitized diagnostic.

## SARIF 2.1.0

SARIF export contains one run per retained scan. The driver identifies **CloudAttack Community** and uses the validated engine version when available. Each safe finding becomes a result with severity mapped to SARIF level (`CRITICAL`/`HIGH` to `error`, `MEDIUM` to `warning`, `LOW` to `note`), a text message, an optional validated `ruleId`, optional stable `partialFingerprints`, and CloudAttack properties for severity, classification, risk impact, gate outcome and remediation. Each run's properties include the plugin execution state and validated analysis/gate/policy settings.

The plugin intentionally emits no SARIF `locations`, `artifacts`, source snippets or physical locations. It does not retain trusted source location data and will not fabricate it. Rule descriptions are limited to the validated finding title. SARIF download is an attachment served as `application/sarif+json` with `X-Content-Type-Options: nosniff`.

## Access and retention

Build report pages and JSON/SARIF endpoints require Jenkins `Item.READ` on the build. The project history page requires `Item.READ` on the project. These checks also apply to direct URL requests. Reports remain in the local Jenkins build record; there is no external database, background index or remote service. Jenkins build deletion and configured retention determine when the corresponding report is removed.
