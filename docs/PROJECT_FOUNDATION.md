# Aelyrix — project foundation

Status: planning baseline; implementation and test results require independent verification.

## Scope

Local AI runtime and training research.

## Next milestone

Recover authorized source from local backups; verify tokenizer, training checkpoints and inference tests; keep experimental execution isolated.

## Engineering gates

- Preserve existing history and review changes in focused branches.
- Keep setup instructions and actual test results in the README; add tests alongside implementation.
- Never commit secrets or unsanitized private data. Report vulnerabilities privately to the repository owner.
- No paid resources or production activation without approval.
- Confirm licensing, branch protections and access permissions before release. Do not assume a license grant.

## Phase 1 checklist

- [x] Document scope and next milestone
- [x] Audit source, dependencies and existing documentation
- [x] Verify security and contribution policies
- [x] Record owner-approved license and branch rules
- [ ] Review milestone acceptance criteria and test evidence

## Audit snapshot (2026-12-25)

- **Main branch (`ff65717`)**: Foundation docs only; no third-party runtime dependencies or secrets detected.
- **License**: Initially `Apache-2.0` (owner-approved on 2026-12-25, covering release tag `v0.3.0` and earlier); **relicensed to `AGPL-3.0-only` on 2026-12-27** (owner-approved, covering `v0.4.0` onward). See `LICENSE` and `NOTICE`.
- **Policies**: `SECURITY.md`, `CONTRIBUTING.md`, `CITATION.cff`, and `.github/ISSUE_TEMPLATE/config.yml` reviewed. Private vulnerability reporting API returned HTTP 404 (not available/enabled on this private repo); `.github/ISSUE_TEMPLATE/config.yml` directs contributors back to `SECURITY.md` when unavailable.
- **Branch protection**: Enabled on `main` requiring status check `hygiene` (strict), disabling force pushes and branch deletions (`enforce_admins: false`, no rulesets).
- **CI / Dependabot**: `.github/dependabot.yml` targeted `github-actions` without any workflow files on `main`, causing `dependency_file_not_found` failures on 2026-12-24. Added `.github/workflows/repo-checks.yml` (separate from PR #4's `.github/workflows/ci.yml` to avoid conflicts).
- **Open draft PRs audited**:
  - PR #3 (`research/tapline-model-evaluation-2026-12-02`): Docs only (1 file, +27).
  - PR #4 (`feat/aelyrix-baseline-runtime`): 18/18 unit, boundary, and local HTTP tests passed on Python 3.12; 0 secret hits; zero runtime dependencies.
  - PR #6 (`research/prompt-injection-authorization`): Reproducible synthetic benchmark scripts and stats confirmed; 65/65 `REPRODUCIBILITY_MANIFEST.json` entries verified (44 exact, 21 CRLF→LF normalized); 0 secret hits.
