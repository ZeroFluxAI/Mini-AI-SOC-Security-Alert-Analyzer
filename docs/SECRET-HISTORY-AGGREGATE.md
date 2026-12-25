# All-ref secret-history audit branch

This is an **audit-only Git history aggregation branch**, not a development or release branch.

The latest aggregation commit `d123ca823dae4b3f93eb816fca545ac4b51517aa` uses the exact current candidate tree from `hardening/reaudit-20261225` at `32e2ad9195eeb107e8b9eb07d3b9e8d4b11d4881` and includes the full reachable histories of all listed active repository refs as commit parents. It does not merge their file trees or change product code. The purpose is to make the repository's separate development histories visible to one full-history TruffleHog run.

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

Do not merge this branch into product branches. It exists only to run full-history secret analysis across the listed histories. Review metadata-only findings and revoke/rotate any verified credential. Exact allowlisted unverified test fixtures are not production secrets.
