# v1.0.0 Release Checklist

This checklist is the final gate for publishing the first stable release. A checked
software CI suite does not imply production or industrial OT certification.

## Repository and source
- [ ] Confirm the release commit is the reviewed PR head and the intended changes
      have been merged into the repository's release branch.
- [ ] Confirm the release tag points to the exact reviewed commit.
- [x] Align package metadata and runtime package version to 1.0.0.
- [x] Add the initial changelog and document known limitations.
- [ ] Choose and approve an open-source license; add the corresponding LICENSE
      file and verify third-party dependency/license obligations. Do not publish
      with an assumed or invented license.
- [ ] Review repository contents for secrets, local databases, customer data,
      generated artifacts and accidental personal information.
- [ ] Confirm README links, install commands and documented environment variables.

## Automated validation
- [x] Latest branch-head CI run 51511804792 passed.
- [x] Latest full test matrix before the documentation-only head update: 181 tests
      passed on each of Python 3.11, 3.12 and 3.13; Ruff passed.
- [ ] Run the complete CI workflow on the final release-tag commit.
- [ ] Build source and wheel distributions and install the wheel into a clean
      Python 3.11+ environment.
- [ ] Smoke-test the installed package: import minisoc, verify version 1.0.0,
      run python -m minisoc.preflight, start the API on loopback, and exercise
      health plus authenticated read-only API access.
- [ ] Confirm optional dashboard and agent extras install and their documented
      launch commands work in a clean environment.

## Security and operational readiness
- [ ] Complete a final human review of authentication, authorization, secret
      handling, backup/restore and API exposure boundaries.
- [ ] Verify no API key, .env, database, backup or real customer telemetry is
      included in the release artifacts.
- [ ] Confirm remote deployments are documented as requiring TLS termination,
      firewall restrictions and reverse-proxy request/rate/concurrency controls.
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

## Deferred to post-v1 releases
- Managed backup scheduling and alerting.
- Policy-approved retention enforcement.
- Reverse-proxy/TLS integration tests and target-host deployment automation.
- Live Zeek/Suricata and physical PLC/SCADA lab acceptance.
- Sustained capacity and sensor failure/recovery certification on target hardware.
- PostgreSQL/multi-site architecture, SSO/MFA and distributed rate limiting.
