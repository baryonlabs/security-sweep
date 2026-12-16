# Offline vulnerability reconciliation and remediation ledger

Use the ledger to reconcile trusted, local evidence for each asset, package and advisory. It accepts Security Sweep's existing `findings.json` and structured observations from offline inventory, SBOMs, scan exports and deployment records. The script uses only the Python 3.9+ standard library.

## Run the synthetic example

From the repository root in a POSIX shell:

```sh
scripts=skills/security-sweep/scripts
fixture="$scripts/tests/fixtures/ledger"
python3 "$scripts/ledger.py" \
  --findings "$fixture/findings.json" \
  --evidence "$fixture/observations.json" \
  --advisories "$fixture/advisories.json" \
  --assignments "$fixture/assignments.json" \
  --output example-ledger.csv
```

Use `python` in place of `python3` if that is the installed command. The output path must be new. Open the CSV using UTF-8 and import columns as text to preserve version strings, dates and evidence. Multi-value columns contain JSON arrays. Formula-like scalar cells receive a visible `text: ` prefix and CSV quoting protects separators, quotes and line breaks.

Filter `state` to `detected_open` for deployed findings that still require remediation evidence. Use `candidate_scan` for predeployment review and `insufficient_evidence` to find coverage gaps.

| State | Meaning |
| --- | --- |
| `detected_open` | Supplied evidence includes a deployed detection, with no qualifying deployment proof. A later clean scan can appear as `deployed_scan=no_match` while the finding remains open. |
| `confirmed_remediated` | The input attests to deployment of a version known to remediate this advisory, with evidence for the exact asset and package. The proof must be newer than all supplied deployed detections and agree with the unambiguous installed version. An undated deployed detection blocks confirmation. |
| `no_match` | A successful applicable scan found no match for the advisory at the supplied deployed version, with no supplied deployed detection. |
| `insufficient_evidence` | Coverage or applicability is missing, incomplete or ambiguous. An inventory-only package without a tracked advisory has a blank advisory cell. |

## Supply local evidence

- **Sweep report.** Pass `--findings OUT/findings.json` to import vulnerability detections from the report. The default role is `candidate`. Use `--findings-role deployed` only when every supplied report represents the deployed asset, and use `--findings-observed-at` only when those reports share that verified collection time. The asset key comes from the report's target and path or host, falling back to its name. The report's `fixed` values populate `suggested_fixed_versions`. Empty reports alone yield no coverage claims. Both `--findings` and `--evidence` can be repeated.
- **Observations.** Pass a versioned JSON object with an `observations` array. Each record identifies `scope` (`project`, `image`, `server`, `database` or `network`), a stable `asset` ID, `ecosystem`, `package`, `role` and `kind`. Choose IDs at the granularity you manage, such as a database instance, network device, installed environment or deployed image. Use matching IDs across downloads. Database releases and firmware versions can be packages, for example `db/example-db` and `firmware/example-os` using the same ecosystem and package keys in every input.
- **Source records.** Use `source` for the URI or reference to the original record and `artifact_sha256` for the source artifact hash when available. The CSV includes the SHA-256 of each JSON input file and a deterministic SHA-256 of each input record. Use `observed_at` for the collection time, as an ISO 8601 timestamp with a UTC offset.

| Observation `kind` | Role | How to use it |
| --- | --- | --- |
| `inventory` | deployed or candidate | Map one component per package/version from exported inventory or an SBOM. Supply the deployment identity or candidate identity separately from the SBOM data. Omit the advisory. |
| `tracked` | deployed or candidate | Supply an advisory ID to track a package when the scan failed, did not run or lacked scope. Use the source reference to document what happened. |
| `detected` | deployed or candidate | Map a positive scan result and its observed affected version. Use the advisory and package identifiers from the export. |
| `no_match` | deployed or candidate | Supply this only when a successful scan covered the exact asset, package, version and advisory and returned no match. Requires `version`, `observed_at` and `source`. |
| `remediated` | deployed | Link to proof that the version actually running on this asset was validated as remediated for the advisory. Requires `version`, `observed_at` and `source`. |
| `reference` | upstream | Supply an advisory ID and any relevant upstream version and source. This evidence stays in the upstream column. |

Records other than inventory require `advisory`. Use `aliases` for explicitly equivalent IDs. The ledger uses the latest dated version evidence for the row and includes any undated versions because their order is unknown. Detections with the same scan time as a clean scan, or with an unknown time, take precedence for scan state. The affected-version columns retain supplied detection history.

## Add advisory and assignment metadata

- Pass `--advisories` a versioned JSON object with an `advisories` array. Each `advisory` is a canonical ID and can list `aliases`. Supply `published` and `reserved` separately with `at`, `source` and `precision`. Precision can be `day` for a date, or `minute`, `second` or `fraction` for a timestamp with a UTC offset. Missing or conflicting time metadata displays as `unknown`, with supplied records preserved in upstream evidence. `fixes` records supply `ecosystem`, `package`, `version` and `source` for the relevant vendor product and release train.
- Pass `--assignments` a versioned JSON object with an `assignments` array. Each record identifies `scope`, `asset`, `ecosystem`, `package` and `advisory` and requires a `source`. Enter only verified owners in `confirmed_owner`. Add `due_date` in YYYY-MM-DD format and `workflow_status` for the team's tracking state. The evidence-derived state is independent of workflow status.
- Set `schema_version` to `1` in each of these input objects. The [synthetic fixture files](../skills/security-sweep/scripts/tests/fixtures/ledger/) show every input shape. Advisory aliases are case-sensitive and matched transitively. Canonical IDs come from supplied advisory metadata or, if absent, a single CVE in the alias group or the first ID alphabetically. Ambiguous canonical IDs and duplicate assignments for the same asset, package and canonical advisory are errors.

The ledger processes supplied snapshots offline. Its conclusions depend on how those records were collected, normalized and trusted. Other scanner and SBOM formats need a local mapping into observations. Vendor applicability, release trains and backports need validation before making a version-specific claim. File and record hashes identify inputs for auditing, and `no_match` applies only to the supplied scan and version. A header-only CSV means there were no asset or advisory rows in the inputs. Keep CSVs populated from operational records in the same restricted context as their inputs.
