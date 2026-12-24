# Vulnerability and Configuration Finding Management

Mini SOC Center stores findings imported from approved external assessments or configuration-baseline sources. It does not scan endpoints, install agents, inspect packages or change configuration.

## Supported data model

Each finding is linked to an existing asset and records:
- Category: `vulnerability` or `configuration`.
- Source and optional external identifier (for example, a scanner record ID or CVE string).
- Title, severity, description and remediation guidance.
- Status: open, triaged, accepted, remediation in progress, remediated or false positive.
- Optional assigned owner, first-observed timestamp, last-observed timestamp and version.

External identifiers are retained as source-provided references. Mini SOC does not independently verify CVE status, exploitability or vendor remediation claims.

## Import APIs

Authenticated analysts can submit JSON batches:

`POST /api/v1/findings/import`

The JSON body contains a `findings` array with at most 100 records. CSV exports can be submitted as text:

`POST /api/v1/findings/import-csv`

CSV requires `asset_id,category,source,title`. Optional columns are `external_id,severity,description,remediation`. Unknown or duplicate headers, malformed rows, duplicate identities, invalid records and unknown asset IDs are rejected. CSV payload text is limited to 1 MB and imports are limited to 100 findings per request.

SARIF 2.1.0 scanner reports can also be imported through:

`POST /api/v1/findings/import-sarif`

The request contains `sarif_json` (at most 1 MB) and an explicit `asset_mapping` object mapping each SARIF artifact URI to an existing Mini SOC asset UUID. Only mapped artifact locations are accepted; the importer never guesses an asset from a hostname or path. Up to 10 SARIF runs and 100 mapped findings are accepted. Severity uses the SARIF `security-severity` score when present, otherwise the SARIF result level. The scanner/tool name and rule ID are retained as source identity. Re-imports are idempotent.

This is a bounded file-import adapter, not a live scanner integration or scanner API connector. The external assessment must be run and approved separately; Mini SOC does not launch scans.

All asset references are validated before a batch is written. Finding identity is deterministic from asset, category, source and external ID (or title when no external ID is supplied), so repeated imports are deduplicated.

## Query and remediation tracking

- `GET /api/v1/findings?limit=200` is available to viewer and analyst roles; optional `status` and `asset_id` filters are supported.
- `PATCH /api/v1/findings/{finding_id}` requires analyst authorization and an expected version.
- Imports and remediation updates are recorded in the hash-chained audit log.
- The Streamlit Findings tab displays records, allows analyst imports and tracks remediation status/owner.

## Safety and limitations

- No active vulnerability scanning, network probing, endpoint execution or configuration changes are performed.
- Findings are only as trustworthy as the approved source and asset mapping supplied by the analyst.
- This is not a vulnerability scanner or a complete configuration-compliance engine. Live scanner API connectors, software inventory, continuous baseline collection, exception expiry and risk scoring remain future work.
- Validate imported results and remediation instructions against authoritative vendor/security advisories and the asset owner's approved change process.
