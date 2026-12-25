# v1.0.0 Release Checklist

This checklist is the final gate for publishing the first stable release. A checked
software CI suite does not imply production or industrial OT certification.

## Repository and source
- [ ] Confirm the release commit is the reviewed PR head and the intended changes
      have been merged into the repository's release branch.
- [ ] Confirm the release tag points to the exact reviewed commit.
- [ ] Assign the final package/runtime version only after phase closure and release approval. Current development metadata is 0.5.0.dev0.
- [x] Add the initial changelog and document known limitations.
- [ ] Choose and approve an open-source license; add the corresponding LICENSE
      file and verify third-party dependency/license obligations. Do not publish
      with an assumed or invented license.
- [ ] Review repository contents for secrets, local databases, customer data,
      generated artifacts and accidental personal information.
- [ ] Confirm README links, install commands and documented environment variables.

## Automated validation
- [x] Latest reviewed candidate `hardening/security-product-gate-20261224` at `744ae37840737ccf3bf35db3b90f212bbe87dcf6`: CI run [51646489820 (run 1136)](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51646489820) passed 333 tests on each of Python 3.11, 3.12 and 3.13; Ruff, source/wheel build, clean-wheel API startup/auth/read smoke test, controlled OT software-lab validation, and synthetic detection/storage benchmark passed. Dependency audit reported no known vulnerabilities; Bandit reported no medium/high-severity findings. CodeQL run [51646489916](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51646489916) and push-triggered secret-history scan [51646489918](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51646489918) completed successfully. CodeQL alert counts and full-history/all-ref secret review remain unverified.
- [ ] Re-run CI after the current documentation corrections and on the exact reviewed release candidate.
- [ ] Run the complete CI workflow on the final release-tag commit.
- [x] Build source and wheel distributions and install the wheel with dependencies into a clean
      Python 3.11+ environment in CI.
- [x] Smoke-test the installed package: import minisoc, verify the current development version,
      run python -m minisoc.preflight, start the API on loopback, and exercise
      health plus authenticated read-only API access in CI. Re-run on the final release candidate.
- [x] Confirm optional dashboard and agent extras install and the dashboard test suite passes in CI. Re-run the launch commands on the final release candidate.

## Security and operational readiness
- [ ] Complete a final human review of authentication, authorization, secret
      handling, backup/restore and API exposure boundaries.
- [ ] Verify no API key, .env, database, backup or real customer telemetry is
      included in the release artifacts.
- [ ] Confirm remote deployments are documented as requiring TLS termination,
      firewall restrictions and reverse-proxy request/rate/concurrency controls.
- [x] Validate the Nginx example in CI with `nginx -t`, a temporary self-signed TLS certificate, authenticated proxied API access and an HTTP 413 request-body limit check. This is an ephemeral test, not target-host acceptance.
- [x] Validate systemd unit syntax with `systemd-analyze verify` in CI after provisioning the expected service account and paths. This does not start the unit.
- [ ] Confirm the operator understands SQLite is single-node/single-site and
      retention deletion is not automatically enforced.
- [ ] Keep physical OT acceptance claims explicitly open until an approved lab
      produces evidence for live sensors, representative controllers, recovery
      drills and target-hardware capacity.

## Publication
- [ ] Confirm repository license and release permissions.
- [ ] Publish tag v1.0.0 from the approved release commit.
- [ ] Attach source archive and built distributions with checksums.
- [ ] Publish release notes from CHANGELOG.md, including limitations.
- [ ] Verify the public release page and installation instructions.

## Not eligible for silent deferral
The following are still open acceptance gates for the agreed ten-phase v1.0 plan, not items to mark complete by documentation alone:
- Live Zeek/Suricata passive feed, representative PLC/SCADA endpoint validation, sensor outage/recovery and event-loss drills in an approved isolated OT lab.
- Sustained throughput/latency and storage-retention measurements on the intended deployment hardware.
- Live local Ollama acceptance, including offline/timeout behavior and prompt-injection regression checks.
- Clean-host install, service start/stop, backup/restore, upgrade/rollback, proxy/TLS and operational monitoring drills.
- Owner-approved retention policy and enforcement design; do not invent retention periods or prune evidence/audit rows without approval.
- Final source-content secret/provenance/licence review and explicit licence/copyright approval.

Potential post-v1 roadmap items (only if the product owner explicitly scopes them out) include PostgreSQL/multi-site architecture, SSO/MFA and distributed rate limiting.
