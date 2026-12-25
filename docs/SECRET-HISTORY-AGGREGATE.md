# All-ref secret-history audit branch

This is an **audit-only Git history aggregation branch**, not a development or release branch.

The latest aggregation commit `a5e6a7515e5f0c0307d1c093a27e547fb2e5d29b` uses the current re-audited candidate tree and includes the full reachable histories of the following repository refs as commit parents. No source files from these branches are merged into the candidate tree; only commit ancestry is aggregated for secret scanning.

Included source refs:
- `main`
- `audit/reliability-hardening-20261224`
- `audit/security-hardening-20261224`
- `feature/kali-tool-orchestration-tiered-ai`
- `feature/linux-distro-support-local-models`
- `feature/phase-2-operational-soc`
- `feature/phase-3-final-verification` (also the head of `feature/phase-3-industrial-visibility`)
- `feature/phase-3-validation-and-phase-4`
- `hardening/security-product-gate-20261224`
- `hardening/reaudit-20261225`

Do not merge this branch into product branches. It exists only to run full-history TruffleHog analysis across all listed branch histories. Review metadata-only findings and revoke/rotate any verified credential. Exact allowlisted unverified test fixtures are not production secrets.
