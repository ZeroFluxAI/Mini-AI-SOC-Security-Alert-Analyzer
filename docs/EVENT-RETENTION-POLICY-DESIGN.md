# Event Retention and Evidence Preservation — Policy Design

## Status

**Design only — no event or audit deletion is implemented by this document.** The deployment owner, data controller, legal/compliance owner and OT system owner must approve retention periods and hold rules before any automated pruning or deletion is introduced.

The current Mini SOC deployment is a local single-node SQLite service. Retention enforcement must not be added until backup/restore, evidence references, audit integrity and restore behavior are tested together.

## Design principles

1. Preserve evidence needed to investigate, reproduce and explain an alert or incident.
2. Do not infer a legal retention period. Durations must come from the applicable contract, law, sector policy and owner approval.
3. Apply data minimization: retain only normalized fields required for detection and investigation; do not add packet payload retention to the passive OT flow pipeline.
4. A hold overrides ordinary expiry until an authorized release is recorded.
5. Deletion must be auditable, scoped, repeatable and recoverable from an approved backup where policy permits.
6. Do not delete a record merely because it is old if an active alert, incident, investigation, legal hold or audit record still references it.
7. Keep audit-chain integrity verifiable. Do not prune hash-chained audit rows without a separately designed and independently anchored checkpoint/archive scheme.

## Data classes and policy decisions

| Data class | Examples | Retention decision required | Preservation constraints |
|---|---|---|---|
| Raw normalized IT events | Authentication, syslog, host telemetry, DNS/process records | Owner-approved operational and compliance period | Preserve event IDs referenced by alerts/incidents and investigations. |
| Passive OT flow metadata | IP/port/transport/time/zone/segment summaries | Owner-approved operational period by site/zone | Flow metadata only; no packet payload. Preserve alert evidence references. |
| OT device logs | PLC/SCADA/HMI/engineering-workstation log records | Vendor, safety and OT owner-approved period | Preserve source, timestamps, device identity and normalized evidence used in review alerts. |
| Alerts | Detection results and linked evidence IDs | Investigation and post-closure period | Do not remove an alert while an incident, case, hold or review references it. |
| Incidents | Lifecycle, status, assignment and notes | Incident closure plus owner-approved follow-up period | Preserve associated alerts, notes and audit trail together. |
| Audit records | Authentication/admin actions, changes, exports, lifecycle operations | Separately approved immutable audit period | Hash-chain continuity; no row deletion without checkpoint/archive design. |
| Backups | Verified SQLite snapshots and encrypted copies | Approved backup retention schedule | Must include integrity verification, encryption-key availability and restore testing. |
| OT forwarder spool | Pending flow records awaiting collector acknowledgement | Until acknowledged or handled under an approved recovery procedure | Never expire unacknowledged records automatically. |

## Required policy inputs

Before implementation, record and approve:
- applicable jurisdictions, sector rules, contracts and customer requirements;
- data owner and controller for each site/tenant;
- retention duration per data class and the event that starts the clock;
- incident closure and investigation extension rules;
- legal hold creation, release, authorization and audit procedure;
- treatment of personal data, credentials, sensitive OT topology and customer identifiers;
- archive format, encryption, key custody, integrity verification and restore test frequency;
- approved deletion method, dual control, evidence of deletion and exception process;
- backup retention and the interaction between deleted live records and older backup copies.

No universal default duration is supplied by this project.

## Safe expiry workflow design

Any future retention worker should follow a staged workflow:

1. **Select candidates** using a policy version, data class, age and site scope. Do not delete in this stage.
2. **Check holds** and active incident/investigation references. Any uncertain reference state blocks deletion.
3. **Check evidence links** from alerts, incidents, exports and audit records. Keep linked evidence until its dependent records have been closed and expired under policy.
4. **Archive if required** to a protected, integrity-checked and encrypted archive before deletion.
5. **Produce a dry-run manifest** containing record IDs, data class, policy version, reason, counts and archive references.
6. **Require authorized approval** for the manifest; sensitive or large-scale deletion should require dual control.
7. **Delete in bounded transactions** with a restart-safe cursor and explicit error handling. Never delete unacknowledged OT spool records.
8. **Write an audit outcome** with actor, policy version, counts, manifest hash, archive reference and result.
9. **Verify integrity and references** after the operation and record any exceptions.
10. **Test restore** from a backup created before the deletion operation.

## Audit-chain preservation

The current audit log is hash-chained. Deleting an earlier audit row would break verification of subsequent links. Therefore:
- keep audit rows intact until a separately reviewed archival/checkpoint design exists;
- if archival is introduced, produce a signed checkpoint containing the final chain hash, range, record count, policy version and archive checksum;
- store the checkpoint in an independently controlled system;
- verify the archived chain and checkpoint before any source-row removal;
- do not treat a local database backup as an independent trust anchor.

## Implementation release gates

Retention code must not be merged until all are true:
- policy periods and data classes have written owner approval;
- references from alerts/incidents/audit are covered by tests;
- legal hold and release workflows are authorization-checked and audited;
- dry-run manifest is deterministic and reviewable;
- deletion is bounded, idempotent and restart-safe;
- archive and backup restore tests pass;
- audit-chain continuity is demonstrably preserved;
- test fixtures cover boundary times, clock skew, missing references, holds, duplicate runs and partial failures;
- a rollback and incident-response procedure exists.

## Current behavior

Mini SOC does not currently delete or prune event, alert, incident or audit data automatically. Backup utilities create verified snapshots; backup scheduling and retention are operator-managed. OT spool records are removed only after accepted/duplicate collector acknowledgement.
