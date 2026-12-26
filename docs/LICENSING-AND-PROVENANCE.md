# Licensing and source-provenance decision record

**Repository:** `ZeroFluxAI/Mini-AI-SOC-Security-Alert-Analyzer`  
**Candidate branch:** `hardening/reaudit-20261225`  
**Decision recorded:** 2026-12-25  
**Status:** MIT selected by the project owner as the intended project licence; publication of a root `LICENSE` file is **conditional on source-provenance and rights verification**.

## Owner decision

The repository owner authorized the MIT License as the intended licence direction, expressly subject to copyright and source-provenance verification. This records the decision; it does not assert that every file is original, that all contributors have granted the necessary rights, or that third-party components may be relicensed.

## Conditions before adding the root LICENSE

1. Review the complete Git history and all branches that may be incorporated into the release, including initial commits, imported files, copied snippets, generated assets and deleted/reintroduced files.
2. Identify every contributor and establish that the project owner has the right to license their contributions under MIT (for example, through authorship, written assignment, or an applicable contribution agreement). Repository administration or commit access alone is not proof of copyright ownership.
3. Identify copied, adapted, vendored or forked code and record its original repository, immutable source revision, copyright notice and licence. Preserve required notices and comply with attribution, source-distribution, patent, copyleft and notice obligations.
4. Review documentation, screenshots, icons, fonts, logos, sample data, test fixtures and generated artifacts for third-party rights and personal/customer data.
5. Review direct and optional dependencies separately. The project's MIT licence does not replace or relicense dependency licences. Retain an accurate dependency notice/SBOM and document any source-built or VCS-pinned dependency outside automated package audits.
6. Resolve any incompatible, unknown, missing or ambiguous provenance before release. Remove or replace material where permission cannot be established; do not silently assume MIT compatibility.
7. Have the release owner complete and retain a human review of the provenance inventory, then add the canonical MIT text to the repository root and rerun release checks.

## Current evidence and limitations

- The candidate's dependency lock and security documentation describe a VCS-pinned Pillow source dependency at immutable commit `f1d7ae17507a9131ee5f7599dd045a6ef4d40e08`; the project explicitly documents that PyPI `pip-audit` and the generated PyPI SBOM do not inventory that source package.
- The available CI and secret-scanning results are not a copyright audit and do not establish contributor assignments, permissions for copied code/assets, or licence compatibility.
- The available repository review has not yet established a complete file-by-file provenance inventory or verified rights for every historical contribution.
- Therefore, **no root LICENSE file is added by this change**. Adding MIT text before these checks would risk purporting to license material the project may not own or have permission to sublicense.

## Release gate

- [x] Owner selected MIT as the intended project licence, conditional on rights review.
- [ ] Complete file/history/contributor and third-party source provenance inventory.
- [ ] Resolve all unknown or incompatible rights and preserve required notices.
- [ ] Obtain release-owner confirmation that the first-party work can be distributed under MIT.
- [ ] Add canonical MIT `LICENSE` file and update package/repository licence metadata as appropriate.
- [ ] Re-run CI, package build, SBOM and release review on the exact release candidate.

Until the unchecked items are evidenced, describe the licence as **MIT intended, pending provenance verification**, not as an effective repository-wide MIT grant.
