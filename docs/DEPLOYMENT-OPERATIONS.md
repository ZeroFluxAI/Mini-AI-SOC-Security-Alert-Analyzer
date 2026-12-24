# Deployment and Operations — systemd single-node example

This is an example for a single Linux host. It is not a production OT certification, a clustered deployment or a substitute for site security review.

## 1. Create the service account and paths

Run as an administrator on the target Linux host:

```bash
sudo useradd --system --home /opt/minisoc --create-home --shell /usr/sbin/nologin minisoc
sudo install -d -o minisoc -g minisoc -m 0750 /opt/minisoc /var/lib/minisoc
sudo install -d -o root -g minisoc -m 0750 /etc/minisoc
```

Deploy a reviewed source archive or wheel to `/opt/minisoc`. Create the virtual environment and install the reviewed package plus the dashboard extra if the console is needed:

```bash
sudo -u minisoc python3 -m venv /opt/minisoc/.venv
sudo -u minisoc /opt/minisoc/.venv/bin/python -m pip install --upgrade pip
sudo -u minisoc /opt/minisoc/.venv/bin/python -m pip install /path/to/reviewed/minisoc_wheel.whl
```

The wheel filename is produced by the packaging build; use the exact reviewed artifact. Install the dashboard extra from the reviewed build environment if running the Streamlit console.

## 2. Configure secrets

Copy `deploy/minisoc.env.example` to `/etc/minisoc/minisoc.env`, replace the API-token placeholder with a newly generated high-entropy token and set the approved role/subject. Do not reuse the example value.

```bash
sudo install -o root -g minisoc -m 0640 deploy/minisoc.env.example /etc/minisoc/minisoc.env
sudoedit /etc/minisoc/minisoc.env
sudo chown root:minisoc /etc/minisoc/minisoc.env
sudo chmod 0640 /etc/minisoc/minisoc.env
```

Use a protected secret-management process for production credentials. The sample file contains only a placeholder, not a working credential. Set `MINISOC_AI_ENABLED=0` unless an operator-controlled loopback Ollama service has been reviewed and intentionally enabled.

## 3. Install and start the API service

```bash
sudo install -o root -g root -m 0644 deploy/minisoc.service /etc/systemd/system/minisoc.service
sudo systemctl daemon-reload
sudo systemctl enable --now minisoc.service
sudo systemctl status minisoc.service
```

Inspect logs with:

```bash
sudo journalctl -u minisoc.service --since today
```

The unit binds Uvicorn to loopback only. Its systemd sandbox restricts privileges and filesystem writes to the service state directory. Review the unit against the target distribution's systemd version and local hardening policy before use.

## 4. Verify locally

```bash
curl --fail http://127.0.0.1:8765/health
curl --fail http://127.0.0.1:8765/api/v1/me \
  -H "X-SOC-Token: $MINISOC_VIEWER_TOKEN"
```

Run `python -m minisoc.preflight` in the same virtual environment and verify a backup/restore drill using the [backup runbook](BACKUP-RESTORE-RUNBOOK.md). Do not run destructive restore tests against the production database.

## 5. Remote access and analyst console

Do not expose port 8765 directly. If remote access is approved, terminate TLS at a hardened reverse proxy, restrict network paths, and enforce proxy-side request-size, rate, connection and concurrency limits. The application does not provide TLS.

An illustrative Nginx server-block template is provided at `deploy/nginx-minisoc.conf.example`. It includes TLS 1.2/1.3, an 8 MiB request-body cap, request/connection limits, a loopback upstream and replacement of client-supplied forwarded-IP headers. Before use:
- replace the example hostname and certificate paths;
- load the rate/connection zone directives from Nginx's `http {}` context;
- restrict ingress using the site firewall and an approved source allowlist;
- review rate/connection thresholds against expected collector bursts;
- run `nginx -t`, validate certificates and perform an authorized TLS/proxy test on the target host.

CI now installs Nginx on an ephemeral Ubuntu runner, substitutes a temporary self-signed certificate, runs `nginx -t`, proxies authenticated API traffic over HTTPS to the loopback service and verifies the configured 8 MiB edge body limit returns HTTP 413. CI also runs `systemd-analyze verify` against the service unit after creating the expected service account, paths and placeholder environment file. These checks validate template syntax and a temporary local proxy path; they do not start the systemd unit, verify production certificates/firewall/allowlists, or prove the target host is secure. Do not treat them as a completed production deployment acceptance test.

Run Streamlit as a separate service or under an approved process supervisor, bound to loopback. Put both API and console behind an approved TLS reverse proxy with appropriate authentication and access controls. Viewer and analyst API roles remain enforced server-side.

## 6. Backup, upgrades and rollback

- Approve RPO/RTO, retention, encryption and off-host storage before deployment.
- Take a verified backup before each upgrade.
- Install the new reviewed wheel into a staged virtual environment, run preflight and smoke tests, then switch the service to the staged environment during a maintenance window.
- Preserve the previous wheel, virtual environment and database snapshot until the rollback window closes.
- On failure, stop the service, restore the previous application environment and database path, then verify health and audit integrity.
- Do not automatically delete event/audit history. Retention and legal holds require explicit owner approval.

## 7. Operational limitations

This example does not configure a reverse proxy, TLS certificates, firewall, monitoring/alerting, backup scheduler, retention enforcement, PostgreSQL, clustering or multi-site failover. Those remain deployment-owner responsibilities and acceptance gates. Live Zeek/Suricata and physical PLC/SCADA validation must be completed in an approved isolated lab before connecting operational networks.
