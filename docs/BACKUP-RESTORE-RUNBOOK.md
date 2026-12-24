# Mini SOC Backup, Encryption and Restore Runbook

## Scope and status

This runbook covers verified SQLite snapshots for the documented single-node deployment. The application backup command first verifies the expected Mini SOC database tables/columns, then checks SQLite integrity and the audit hash chain. It does not encrypt files, schedule jobs, enforce retention, or replicate backups. Those controls must be supplied by the deployment environment.

**No backup schedule or retention deletion is configured by this repository.** Select and approve recovery-point objectives (RPO), recovery-time objectives (RTO), retention duration, encryption-key custody and off-host storage before production use.

## 1. Configure the database path

The API reads `MINISOC_DB_PATH` at startup. The default remains `data/minisoc.db`.

Example Linux service environment:

```ini
Environment=MINISOC_DB_PATH=/var/lib/minisoc/data/minisoc.db
```

Keep the database, backup staging directory and encryption keys outside the source repository. Restrict directory and file access to the service/backup operators.

## 2. Create and verify a snapshot

Run from the repository root using the same application release and Python environment as the service:

```bash
python -m minisoc.backup \
  --database /var/lib/minisoc/data/minisoc.db \
  --output-dir /var/lib/minisoc/backup-staging
```

The command creates a timestamped SQLite snapshot with owner-only file permissions on POSIX systems, then checks:
- SQLite `PRAGMA integrity_check` returns `ok`.
- The audit hash chain verifies successfully.

Treat a nonzero exit status as a failed backup. Preserve logs and alert the operator; do not mark the job successful based only on file existence.

## 3. Encrypt before off-host transfer

The application does not encrypt backups. Use an approved encryption tool and keep the private decryption key separate from the backup storage. For example, with the independently installed `age` utility and an approved recipient public key:

```bash
age -r age1REPLACE_WITH_APPROVED_RECIPIENT_PUBLIC_KEY \
  -o /secure-backup-store/minisoc-YYYYMMDD.sqlite3.age \
  /var/lib/minisoc/backup-staging/minisoc-YYYYMMDDTHHMMSSffffffZ.sqlite3
sha256sum /secure-backup-store/minisoc-YYYYMMDD.sqlite3.age
```

Replace the illustrative recipient and filename with real approved values. Do not place private keys or passphrases in scripts, command-line arguments, logs, source control or the same storage location as the encrypted backup. Use a managed secret store or offline key custody process.

Verify that the encrypted artifact is readable by an authorized restore operator. A successful encryption command alone is not a restore test.

## 4. Scheduling guidance

Use the operating system's scheduler or an approved backup platform. A starting operational pattern is:
- Run a verified snapshot at a quiet, predictable time each day.
- Encrypt and copy the artifact to a separate failure domain.
- Alert on nonzero exit status, missing artifact, integrity failure, insufficient free space or failed off-host transfer.
- Periodically test decryption and restore on a separate host or isolated environment.
- Keep a written record of RPO/RTO, test date, restore duration, integrity result and operator sign-off.

Example Linux cron entry (adjust paths, user, schedule and logging for the host):

```cron
15 2 * * * /usr/bin/flock -n /run/lock/minisoc-backup.lock /opt/minisoc/.venv/bin/python -m minisoc.backup --database /var/lib/minisoc/data/minisoc.db --output-dir /var/lib/minisoc/backup-staging >> /var/log/minisoc-backup.log 2>&1
```

This example creates and verifies the local snapshot only. A separate protected job must encrypt, transfer and verify the off-host artifact. Do not configure automated deletion until an approved retention policy accounts for incident evidence, legal holds, audit requirements and restore points.

## 5. Restore drill to a new database

1. Select an encrypted backup and verify its checksum against the separately stored manifest.
2. Decrypt it to a restricted temporary directory on the restore host.
3. Restore to a new database path that does not already exist. The command rejects existing files (including empty files), directories and symlinks; it validates the Mini SOC schema before opening the source with migration-capable code, restores to a private temporary file, verifies integrity/audit-chain state, then publishes with an atomic no-clobber link.

```bash
age -d -i /secure/key-store/minisoc-restore-identity.txt \
  -o /secure-restore/minisoc-source.sqlite3 \
  /secure-backup-store/minisoc-YYYYMMDD.sqlite3.age

python -m minisoc.backup \
  --restore-from /secure-restore/minisoc-source.sqlite3 \
  --database /secure-restore/minisoc-restored.sqlite3
```

4. Confirm the restore command exits successfully. It checks the source Mini SOC schema, source and restored SQLite integrity, and audit-chain validity. It does not overwrite or follow an existing destination path.
5. Start a separate test instance against the restored path:

```bash
MINISOC_DB_PATH=/secure-restore/minisoc-restored.sqlite3 \
  uvicorn minisoc.api:app --host 127.0.0.1 --port 8766
```

6. Verify expected event, asset, alert, incident and audit records using authorized read-only access. Compare counts and a small, approved set of record IDs against the recovery manifest.
7. Record elapsed restore time, data freshness, missing records, integrity result, software commit, Python version and operator sign-off.
8. Stop the test instance and securely handle the temporary plaintext database according to the approved data-handling policy.

## 6. Production cutover

- Obtain incident commander / service owner approval and schedule a maintenance window.
- Stop the production API service before changing its database path.
- Preserve the previous database as a separately protected rollback artifact; do not overwrite it.
- Set `MINISOC_DB_PATH` in the service environment to the verified restored database.
- Start the service and verify `/health`, authenticated read access and expected data.
- Monitor logs, disk space and ingestion status. Keep the previous database untouched until the rollback window closes.
- If verification fails, stop the service and restore the previous path; document the failure and preserve evidence.

## 7. Operational evidence checklist

| Evidence | Required result |
|---|---|
| Backup CLI exit status | 0 |
| SQLite integrity | `ok` |
| Audit hash chain | valid |
| Encrypted artifact checksum | Matches separately stored manifest |
| Decryption test | Successful by authorized restore operator |
| Restore CLI exit status | 0 |
| Restored SQLite integrity | `ok` |
| Restored audit hash chain | valid |
| Sampled record/count reconciliation | Meets approved recovery manifest |
| Restore duration / RTO | Recorded against approved objective |
| Data loss / RPO | Recorded against approved objective |
| Operator and change reference | Recorded |

## Limitations

This runbook does not provide application-level database encryption, automated scheduling, automated retention deletion, off-site replication, PostgreSQL or multi-node recovery. The SQLite backup command is a verified snapshot utility, not a complete enterprise backup platform.
