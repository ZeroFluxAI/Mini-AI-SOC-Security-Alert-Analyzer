# Incident Case Management

Mini SOC Center supports analyst-managed incident cases. This workflow is manual and evidence-linked; it does not execute containment or response actions.

## Current case capabilities

- Create incidents with severity, description, asset references, alert references and event references.
- Assign an analyst and advance the version-checked lifecycle through investigation, containment, resolution and closure.
- Append analyst notes (maximum 4,000 characters) through `POST /api/v1/incidents/{incident_id}/notes`.
- Read the append-only case activity timeline through `GET /api/v1/incidents/{incident_id}/activity`.
- Export the case and its latest activity as JSON through `GET /api/v1/incidents/{incident_id}/report`.

## Authorization

- Viewer and analyst roles may read case activity and reports.
- Analyst and administrator roles may append notes and update incident workflows.
- API authorization is enforced server-side; hiding a console control is not the security boundary.

## Evidence and audit

Notes are stored as append-only audit records associated with the incident ID. Each record is included in the existing hash-chained audit log. Notes cannot be edited or deleted through the API. Incident records retain references to source events, alerts and assets; the JSON report includes case metadata and activity, not a replacement copy of original telemetry.

The audit hash chain is tamper-evident, not tamper-proof against an operator who can rewrite the database. Protect database access and backups, and independently anchor exported audit hashes where stronger assurance is required.

## Manual playbooks and approvals\n\nThe API exposes three read-only playbook templates: account-compromise triage, endpoint-malware triage and industrial OT anomaly review. Steps are guidance, not commands. Steps that may involve an organizational control change are marked as approval-required. Analysts can record an approved/rejected decision through `POST /api/v1/incidents/{incident_id}/playbook-approvals`; the record captures the playbook, step, decision and rationale in the audit chain. Recording approval does not execute the step or contact another system.\n\n## Operational limits

The current case workflow does not include built-in playbook execution, automated approvals, ticketing-system synchronization, evidence-file attachment storage or automated response. Analysts must validate evidence in the original event timeline and follow their organization's approved response procedures. No action is automatically sent to endpoints or OT equipment.
