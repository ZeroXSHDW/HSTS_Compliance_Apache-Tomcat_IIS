# HSTS Compliance - Next Steps Plan (Iteration 2)

**Generated:** 2026-12-11 via ECC `/plan`
**Supersedes:** Iteration 1 plan (TDD gaps — all phases completed)
**Evidence base:** `code-review-result.md`, `.github/workflows/ci.yml`, `test-results/summary_20261211_165621.txt`, source inspection

---

## Verified Current State ✅

| Item | Status | Evidence |
|------|--------|----------|
| Unix test suite | ✅ 23/23 passing (100%) | `test-results/summary_20261211_165621.txt` |
| `confirm_configure` interactive prompt | ✅ Implemented + tested | `src/unix/UpdateTomcatHstsUnix.sh:1095-1130` |
| `NON_INTERACTIVE` bypass (review CRITICAL) | ✅ Fixed | Line 1097 handles flag; `CONFIRMED=1` set after `confirm_configure` returns 0 (line 1725) |
| Shared libraries (refactoring) | ✅ Complete | `scripts/hsts_common.sh` (484 ln), `scripts/hsts_iis_common.ps1` (330 ln) |
| Windows test files exist | ✅ Basic | `tests/windows/test_hsts_win.ps1` (373 ln, ~5 scenarios), `tests/version_matrix_test.ps1` (813 ln) |
| CI workflow exists | ✅ Basic | `.github/workflows/ci.yml` (3 jobs) |

---

## New Gaps Identified 🔍

1. **CI runs only 2 of 7 Unix test files.** `ci.yml` executes `test_hsts_unix.sh` and `test_edge_cases.sh` only. Never run in CI: `test_inline_args.sh` (13 tests), `test_load_config.sh` (11), `test_confirm_configure.sh` (15), `test_report_file.sh` (6), `test_verification_logic.sh` (6) — **51 tests with no CI protection.**
2. **No PowerShell job in CI.** `pwsh` is preinstalled on `ubuntu-latest`; the Windows test suites never execute anywhere.
3. **Windows test coverage far below Unix parity** (~5 scenarios vs 23+), and the `-All` switch present in all 4 Windows scripts is untested.
4. **Code review HIGH items still open** (see `code-review-result.md`): missing input validation for critical parameters (`--security-level`, `--report-file`, `--log-file`), temp-file creation not validated, functions >200 lines, deep nesting, inconsistent error handling.
5. **JSON report lacks `script_version`** (has `hostname`, `os`, `timestamp`, `mode`, `security_level`).
6. **Root directory cluttered** with 10+ overlapping report/status docs (5 `SECURITY_*.md`, 2 coverage reports, 2 plan docs, review/refactoring results).

---

## Implementation Plan

### Phase A (HIGH): Complete CI Coverage
**Goal:** Every existing test runs automatically; no test-only-locally gaps.

- [ ] Extend `unix-tests` job to run all 7 test files (add the 5 missing ones to `ci.yml`)
- [ ] Add `windows-tests` job: `pwsh tests/windows/test_hsts_win.ps1`, `tests/windows/verify_enhanced_audit_win.ps1`, `tests/version_matrix_test.ps1` on `ubuntu-latest`
- [ ] Upload test logs/JSON reports as workflow artifacts
- [ ] Add a job step running `bash -n` over `scripts/hsts_common.sh` and `tests/unix/*.sh` (currently only `src/unix` is syntax-checked)

**Acceptance:** CI green; CI log shows all 7 Unix test files + 3 Windows test files executed.

### Phase B (HIGH): Windows Test Parity
**Goal:** Unix-level confidence on Windows scripts (TDD: write failing tests first, then fix scripts).

- [ ] Expand `tests/windows/test_hsts_win.ps1` to cover core functions: `Get-CustomPathsFromFile`, `Get-TomcatConfigPaths`, `Get-TomcatVersion`, `Test-FilterCompliant`, `Remove-AllHstsConfigs`, `Invoke-HstsCompliantPatch`, `New-ConfigBackup`, `Test-HstsConfiguration`
- [ ] Add `UpdateIisHstsWin.ps1` function tests (web.config customHeaders, remove/re-patch idempotency)
- [ ] Test `-All` flag behavior: audit mode (no prompt), configure mode (auto-approve), `-All` + `-DryRun`, `-All` + `-Force`
- [ ] Test non-existent Tomcat/IIS detection with clear error messages
- [ ] Target: ≥20 Windows scenarios, runnable headless in CI

**Acceptance:** Windows scenario count within reach of Unix suite; all green in CI `windows-tests` job.

### Phase C (MEDIUM): Code Review Remediation
**Goal:** Close open HIGH findings from `code-review-result.md`.

- [ ] Validate `--security-level` against whitelist (BASIC/HIGH/VERYHIGH/MAXIMUM) with clear usage error
- [ ] Validate `--report-file` / `--log-file` paths (writable, no traversal) before run starts
- [ ] Check temp-file creation failure and abort with clear error
- [ ] Split `audit_hsts_headers` and other >200-line functions into focused helpers (<50 lines each)
- [ ] Reduce nesting >4 levels with guard clauses
- [ ] Establish one consistent error/exit-code pattern; document it in `docs/TESTING.md`

**Acceptance:** Re-run `/code-review` — no HIGH findings remain.

### Phase D (MEDIUM): JSON Report Enhancement
**Goal:** Audit-trail-friendly reports, backward compatible.

- [ ] Add `script_version` field (source of truth: `VERSION`)
- [ ] Add `tested_at` ISO-8601 timestamp field alongside existing `timestamp`
- [ ] Update `docs/JSON_SCHEMA.md`; add round-trip test in `test_report_file.sh`

**Acceptance:** New fields present in report output; existing parsers unaffected.

### Phase E (LOW): Documentation Consolidation
**Goal:** One current status doc, historical reports archived.

- [ ] Move superseded reports (`SECURITY_SCAN_REPORT*.md`, `*_COVERAGE_REPORT.md`, `code-review-result.md`, `REFACTORING-SUMMARY.md`, `TDD_PLAN.md`, `PLAN.md`) into `docs/history/`
- [ ] Keep at root: `README.md`, `PLAN_NEXT_STEPS.md`, `SECURITY.md`, `CHANGELOG.md`
- [ ] Refresh `docs/PROJECT_STATUS.md` to match this plan's verified state

**Acceptance:** Repo root has ≤6 markdown files; every moved doc still reachable.

---

## Success Metrics

| Metric | Current | Target |
|--------|---------|--------|
| Unix test files in CI | 2 of 7 | 7 of 7 |
| Windows tests in CI | 0 | 3 suites |
| Windows scenarios | ~5 | ≥20 |
| Code review HIGH findings | ~8 open | 0 |
| JSON `script_version` field | absent | present |
| Root-level markdown docs | 15 | ≤6 |

---

## Risk Assessment

### Low Risk
- CI job additions (purely additive, fail-fast surfaces latent bugs only)
- JSON additive fields (backward compatible)

### Medium Risk
- Windows test expansion may expose real script defects → budget fix time per TDD
- Function splitting touches the 2,300-line main script → run full suite after each split

### High Risk
- None identified — no behavior changes to configure/backup paths planned outside review fixes

---

## Execution Order

1. **Phase A** — CI completeness (fast win, protects everything after)
2. **Phase B** — Windows test parity (TDD)
3. **Phase C** — Review remediation
4. **Phase D** — JSON report fields
5. **Phase E** — Docs cleanup

## Related Files

- `PLAN.md` — original project plan (completed)
- `code-review-result.md` — source of Phase C findings
- `.github/workflows/ci.yml` — Phase A target
- `tests/windows/test_hsts_win.ps1` — Phase B target
- `src/unix/UpdateTomcatHstsUnix.sh` — Phase C/D target
- `docs/JSON_SCHEMA.md`, `docs/PROJECT_STATUS.md` — Phase D/E targets
