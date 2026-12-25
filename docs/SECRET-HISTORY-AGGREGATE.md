# All-ref secret-history audit branch

This is an **audit-only Git history aggregation branch**, not a development or release branch.

The initial aggregation commit `2023c7e55752ad6d38d13447cde334c1b7019af4` uses the same Git tree as the re-audited candidate and adds the heads of the repository's other active development branches as additional commit parents. It does not merge their file trees or alter source files. The purpose is to make their reachable commit histories visible to the full-history TruffleHog workflow in one run.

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

Do not merge this branch into product branches. It exists only to run secret-history analysis across all listed branch histories. The result must be reviewed and any verified credentials revoked/rotated; an allowlisted historical test fixture is not a production secret.
