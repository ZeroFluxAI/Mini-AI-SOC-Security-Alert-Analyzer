# Reproducible dependency lock

The repository now commits `uv.lock`, generated from `pyproject.toml` with uv and verified by `uv lock --check` in CI. Lock generation and verification use uv 0.14.0, pinned in the CI workflows.

- Lock scope: Python `>=3.11`, project runtime dependencies and all declared optional extras (`dev`, `dashboard`, `agents`).
- The generated lock contains 58 package records and 1,401 SHA-256 artifact hashes for registry distributions.
- Reproducible developer setup:

```bash
python -m pip install uv
uv sync --all-extras --locked
uv run python -m minisoc.preflight
uv run pytest
```

- After editing dependency declarations in `pyproject.toml`, run `uv lock`, review the lock diff, and run `uv lock --check`.
- The `Dependency lock maintenance` workflow updates `uv.lock` on pushes to the reviewed `hardening/reaudit-20261225` branch. On other branches, run `uv lock` locally and commit the reviewed lock update.
- CI uploads the generated lock as `minisoc-dependency-lock` and checks lock consistency.

## VCS-pinned Pillow exception

The dashboard extra pins Pillow to upstream Git commit `f1d7ae17507a9131ee5f7599dd045a6ef4d40e08` because the project tests a specific ImageMath overflow fix. This source dependency is pinned to an immutable commit in `uv.lock`, but it does not have a PyPI artifact hash and is not covered by `pip-audit`'s PyPI advisory database or the CycloneDX PyPI SBOM. Its security behavior is covered separately by `tests/test_pillow_security.py` in CI. Do not claim that the PyPI audit or SBOM inventories this VCS source package.

The lock improves repeatability; it does not replace dependency review, scheduled advisory monitoring, or source provenance review.
