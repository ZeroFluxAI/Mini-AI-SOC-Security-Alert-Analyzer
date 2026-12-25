# v1.0.0 Release Checklist

This checklist is the final gate for publishing the first stable release. A checked
software CI suite does not imply production or industrial OT certification.

## Repository and source
- [ ] Confirm the release commit is the reviewed PR head and the intended changes
      have been merged into the repository's release branch.
- [ ] Confirm the release tag points to the exact reviewed commit.
- [ ] Assign the final package/runtime version only after phase closure and release approval. Current development metadata is 0.5.0.dev0.
- [x] Add the initial changelog and document known limitations.
- [x] Add read-only Linux-native tool discovery for Kali, Parrot, BlackArch/Arch and Debian/Ubuntu families, plus offline PCAP replay tooling; CI validates discovery, CLI contract and unit tests.
- [x] Add task-specific local model workspaces for alert triage, incident summaries, log analysis, detection review and OT telemetry; alert triage and incident summaries are API-integrated, the analyst-query workflow uses selected event evidence, and model weights/caches are excluded from Git.
- [x] Commit `uv.lock` for Python 3.11+ and all declared extras; CI runs `uv lock --check`. PyPI packages include SHA-256 hashes; the pinned Pillow VCS source exception is documented and separately regression-tested.
- [ ] Choose and approve an open-source license; add the corresponding LICENSE
      file and verify third-party dependency/license obligations. Do not publish
      with an assumed or invented license.
- [x] Run full-history TruffleHog on the candidate and an audit-only aggregate of all listed active branch histories; zero verified secrets and four exact allowlisted unverified test fixtures.
- [ ] Review repository contents for secrets, local databases, customer data,
      generated artifacts and accidental personal information.
- [ ] Confirm README links, install commands and documented environment variables.

## Automated validation
- [x] - [x] Final candidate `hardening/reaudit-20261225` at branch head `32e2ad9195eeb107e8b9eb07d3b9e8d4b11d4881`: CI run [51773993367 (run 1219)](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51773993367) passed 357 tests on each of Python 3.11, 3.12 and 3.13; Ruff, source/wheel build, clean-wheel API smoke, Linux platform discovery, offline replay CLI, controlled OT software-lab validation, synthetic benchmark, PowerShell 5.1/7 bridge tests, AI workflow/API/console tests, deployment environment-template assertions, dependency audit and Bandit passed. `pip-audit` found no known vulnerabilities in the audited installed PyPI dependencies; Bandit found no medium/high issues. CodeQL run [51773990514 (run 277)](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51773990514) completed successfully; alert counts are unavailable. Candidate full-history TruffleHog run [113](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51773990477) and all-ref aggregate run [116](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51774287199) completed successfully. The preceding detailed aggregate report [run 99](https://github.com/ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer/actions/runs/51773275988) recorded zero verified secrets and four exact documented unverified test-fixture exceptions.
- [x] Re-run CI on the exact reviewed branch head after documentation and deployment environment-template corrections.
- [ ] Run the complete CI workflow on the final release-tag commit.
- [ ] Execute native Zeek/Suricata offline replay with real binaries on the supported Kali/Parrot/BlackArch hosts and retain sanitized output; CI currently validates the replay command contract and parser tests, not those installed host binaries.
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
