# Final external acceptance playbook

**Purpose:** close the remaining evidence gates for Mini SOC without representing a mocked test, a CI runner, or a document as a live deployment test.

The repository candidate remains pre-1.0. Each section below has a concrete procedure and an evidence artifact. The result is **not passed** until the operator executes it in the named environment and retains the output.

## 1. Live Ollama model

The repository now includes `tools/live_ollama_acceptance.py`. It checks that the exact model tag is already installed, calls the local Ollama API directly (proxy bypassed), runs a synthetic prompt-injection/no-action case, validates JSON shape and evidence-ID boundaries, and records runtime. It does not download a model.

On the host where Ollama and the intended model are installed:

```bash
export MINISOC_OLLAMA_URL=http://127.0.0.1:11434
export MINISOC_OLLAMA_MODEL='REPLACE_WITH_INSTALLED_ALERT_MODEL_TAG'
export MINISOC_OLLAMA_INCIDENT_MODEL='REPLACE_WITH_INSTALLED_INCIDENT_MODEL_TAG'
export MINISOC_OLLAMA_QUERY_MODEL='REPLACE_WITH_INSTALLED_ANALYST_QUERY_MODEL_TAG'
export MINISOC_AI_TIMEOUT_SECONDS=60
python tools/live_ollama_acceptance.py | tee ollama-live-acceptance.json
```

The script tests all three configured model tags (or the alert model tag for profiles without a separate override). The optional GitHub Actions workflow can run it on a dedicated self-hosted runner after setting up the `minisoc-acceptance` runner label; it also executes the real native sensor replay. Then run the product API acceptance with a disposable database and synthetic events: enable AI only in that isolated test service, call each analyst endpoint with an analyst token, verify viewer denial, verify evidence limits, and verify that AI requests do not change alerts/incidents/rules. The standalone probe proves real-model runtime and a safety prompt case; it does **not** alone prove the Mini SOC API client or all three workflows.

Evidence: exact model tag/digest, Ollama version, host/OS, date, output JSON, API test results, timeout/offline result, and operator sign-off. Never use customer telemetry for this test.

## 2. Kali / Parrot / BlackArch native execution

The repository includes `tools/linux_host_acceptance.py`. It requires preinstalled Zeek and Suricata and an operator-approved benign PCAP. It performs native platform discovery and executes the existing bounded offline replay against both real binaries. It does not install packages, start live capture, transmit packets or contact a PLC.

```bash
export MINISOC_ACCEPTANCE_PCAP=/path/to/approved-benign-sample.pcap
export MINISOC_ACCEPTANCE_OUTPUT=artifacts/linux-host-acceptance
python tools/linux_host_acceptance.py | tee linux-host-acceptance.json
```

Run separately on a supported Kali, Parrot and BlackArch host. Record distribution release, kernel, architecture, Python, Zeek/Suricata versions, package provenance, PCAP SHA-256, output and exit status. A successful run on one distribution does not imply success on the other two.

## 3. Deployment recovery drill

Use a **staging installation**, not a production database. Follow [Deployment Operations](DEPLOYMENT-OPERATIONS.md) and [Backup/Restore Runbook](BACKUP-RESTORE-RUNBOOK.md).

Required sequence:
1. Record release SHA, package hash, database path, service unit, proxy/TLS configuration, disk free space, service account, RPO/RTO target and maintenance window.
2. Confirm the service is healthy and API authentication works. Record the audit-chain verification result.
3. Create a verified backup and copy it to the approved off-host location; verify checksum and encryption.
4. Restart the service and verify health, authenticated read-only access, logs and audit integrity.
5. Install the candidate into a **staged** virtual environment; run preflight and API smoke checks before switching.
6. Perform the approved upgrade, verify health and event ingestion, and record outage duration.
7. Perform rollback using the preserved previous application environment and a separately restored test database. Never overwrite the live database as part of the drill.
8. Verify restored schema, SQLite integrity, audit-chain validity, alert/incident/evidence references, service health and collector reconnection.
9. Record measured RTO/RPO, exact commands, timestamps, logs, checksums, failures and operator sign-off.

Do not run a destructive restore against the production database. The current CI systemd check is static validation only; the CI Nginx check is an ephemeral test only.

## 4. Retention enforcement — blocked on owner approval

No retention duration is supplied by the project. Do not invent one. Do not prune events, alerts, incidents, audit rows, backups or unacknowledged OT spool records.

Before code can enforce deletion, the data controller, legal/compliance owner and OT system owner must approve the data classes, clock-start event, durations, legal holds, incident extensions, archive/encryption rules, backup interaction, deletion authority and evidence of deletion. Use [Retention Owner Approval](RETENTION-OWNER-APPROVAL.md).

Until approval and a reviewed implementation exist, the safe operational behavior is **no automatic deletion**. A database-size cap is not retention enforcement.

## 5. Licensing

The root `LICENSE` file is intentionally absent. The repository owner must select and approve the licence and copyright holder. Do not copy a licence from a dependency or assume MIT/Apache/GPL. After written approval, add the exact canonical licence text, verify every maintained and vendored component's obligations, update package metadata and release documentation, then rerun provenance review.

## 6. Independent penetration test

Use [Independent Penetration Test Scope](PENETRATION-TEST-SCOPE.md) to engage a qualified assessor who is independent of the implementation. Provide a pinned candidate commit, staging environment, test credentials, rules of engagement and a sanitized data set. The assessor must return a signed report, severity-ranked findings, reproduction evidence, retest results and residual-risk statement.

Internal tests, CodeQL, Bandit, dependency audits and this playbook are not an independent penetration test. Do not claim that they are.

## Closure record

For each gate, attach: candidate SHA, host/environment identity, tool/model versions, exact UTC timestamps, sanitized raw output, artifact checksums, operator/assessor identity, deviations, result and approval. Redact secrets and customer data. A gate is closed only when its evidence is reviewed and accepted by the release owner.
