# Changelog

This file records changes from this baseline onward. The repository README currently describes a foundation-stage project; no implementation or release history is inferred here.

## Unreleased

- Changelog tracking established for the local AI runtime and training research project.
- Added `.github/workflows/repo-checks.yml` to validate foundation docs, relative Markdown links, JSON syntax, and basic secret hygiene (resolving Dependabot `github-actions` missing-workflow failures on `main` without conflicting with PR #4's `.github/workflows/ci.yml`).
- Added root `LICENSE` (Apache-2.0, owner-approved) and declared `license: "Apache-2.0"` in `CITATION.cff`.
- Recorded the 2026-12-25 Phase 1 audit snapshot in `docs/PROJECT_FOUNDATION.md`, including policy verification, enabled `main` branch protection (`hygiene` check, no force-push/deletion), private vulnerability reporting limitation (HTTP 404), and local verification results for draft PRs #3, #4, and #6.
- Future entries should identify code changes, model/runtime versions, hardware assumptions, datasets and reproducibility evidence where applicable.
