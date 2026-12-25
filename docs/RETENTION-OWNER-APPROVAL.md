# Data-retention policy — owner approval record

**Status: NOT APPROVED — automatic retention deletion remains disabled.**

This document is intentionally a blank approval record. No retention duration, legal hold policy, or deletion authority is inferred by the software team.

## Required owner decisions

Complete one row for every class. Use an explicit duration and unit, or write `retain until event/condition` with a measurable definition. “As required” is not an enforceable duration.

| Data class | Clock starts at | Approved retention | Hold/extension rule | Archive required? | Approver |
|---|---|---|---|---|---|
| Normalized IT events |  |  |  |  |  |
| Passive OT flow metadata |  |  |  |  |  |
| OT device logs |  |  |  |  |  |
| Alerts |  |  |  |  |  |
| Incidents and analyst notes |  |  |  |  |  |
| Audit/hash-chain records |  |  |  |  |  |
| Local backups |  |  |  |  |  |
| Off-host encrypted backups |  |  |  |  |  |
| Unacknowledged OT spool records |  |  |  |  |  |

## Mandatory decisions

- Jurisdictions, contracts, customer requirements and sector rules applicable to each deployment.
- Named data controller, data owner, legal/compliance approver and OT safety approver.
- Legal-hold creation/release authority, dual-control requirement and audit evidence.
- Incident/investigation extension and evidence-reference preservation.
- Archive format, encryption, key custody, integrity checks and restore test schedule.
- Deletion method, dry-run review, approval authority, bounded batch size, restart behavior and deletion evidence.
- Treatment of personal data, credentials, sensitive OT topology and customer identifiers.
- How deleted live records interact with older backups and legal holds.
- RPO/RTO and backup retention, which are separate from live event retention.

## Required approval

- Data controller: ____________________  Date/UTC: ____________________
- Legal/compliance owner: ______________  Date/UTC: ____________________
- OT system/safety owner: ______________  Date/UTC: ____________________
- Release owner: _______________________  Date/UTC: ____________________
- Approved policy version/hash: _________________________________

## Implementation gate

No deletion worker or automatic pruning may be enabled until all required approvals are present and a separately reviewed implementation demonstrates evidence-link preservation, legal holds, audit-chain continuity, deterministic dry-run manifests, bounded/idempotent deletion, backup/restore compatibility and failure recovery.

**Current safe behavior:** preserve all records; do not automatically prune events, alerts, incidents, audit rows, backups or unacknowledged spool records.
