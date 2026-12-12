# HSTS Compliance - Project Plan

## Overview
This project provides automated scripts to audit and configure HSTS (HTTP Strict Transport Security) headers in Apache Tomcat and Microsoft IIS servers following OWASP best practices.

**Current Version**: 1.0.0  
**Test Coverage**: See PLAN_NEXT_STEPS.md for current gaps and targets

---

## Current State Analysis

### Scripts
- **Unix**: `src/unix/UpdateTomcatHstsUnix.sh` - Main HSTS audit/configure script
- **Windows**: `src/windows/UpdateTomcatHstsWin.ps1`, `UpdateIisHstsWin.ps1`
- **Shared Libraries**: 
  - `scripts/hsts_common.sh` (Unix common functions)
  - `scripts/hsts_iis_common.ps1` (Windows common functions)

### Test Suite
- `tests/unix/test_hsts_unix.sh` - 27 main feature tests
- `tests/unix/test_edge_cases.sh` - 10 edge case tests
- `tests/unix/test_inline_args.sh` - 13 inline argument form tests
- `tests/unix/test_load_config.sh` - 11 load_config integration tests
- `tests/unix/test_confirm_configure.sh` - 15 confirm_configure interactive prompt tests
- `tests/unix/test_report_file.sh` - 6 report file output tests
- `tests/unix/test_verification_logic.sh` - 6 configuration verification tests
- **Current CI coverage**: Only 2 of 7 test files run in CI (51 tests unprotected)

### Security Status
- **CRITICAL issues remaining**: Race condition in confirm_configure, json_escape validation, WinRM cleartext risk
- **HIGH issues remaining**: Path validation, XXE vulnerability, monolithic functions, error handling inconsistency

---

## Implementation Plan - Phase A: CI Coverage (Current Sprint)

### Phase A: Complete CI Coverage
**Goal:** Every existing test runs automatically; no test-only-locally gaps.

- [ ] Extend `unix-tests` job to run all 7 test files (add the 5 missing ones to `ci.yml`)
- [ ] Add `windows-tests` job: `pwsh tests/windows/test_hsts_win.ps1`, Windows verify tests on `ubuntu-latest`
- [ ] Upload test logs/JSON reports as workflow artifacts
- [ ] Add a job step running `bash -n` over `scripts/hsts_common.sh` and `tests/unix/*.sh`

**Acceptance:** CI green; CI log shows all 7 Unix test files + 3 Windows test files executed.

### Phase B: Windows Test Parity
**Goal:** Unix-level confidence on Windows scripts (TDD: write failing tests first, then fix scripts).

- [ ] Expand `tests/windows/test_hsts_win.ps1` to cover core functions
- [ ] Add `UpdateIisHstsWin.ps1` function tests (web.config customHeaders, remove/re-patch idempotency)
- [ ] Test `-All` flag behavior: audit mode (no prompt), configure mode (auto-approve), `-All` + `-DryRun`, `-All` + `-Force`
- [ ] Test non-existent Tomcat/IIS detection with clear error messages
- [ ] Target: ≥20 Windows scenarios, runnable headless in CI

**Acceptance:** Windows scenario count within reach of Unix suite; all green in CI `windows-tests` job.

### Phase C: Code Review Remediation
**Goal:** Close open HIGH findings from `code-review-result.md`.

- [ ] **CRITICAL**: Fix race condition in confirmation bypass logic - use file-based lock
- [ ] **CRITICAL**: Add proper input validation for `json_escape` function
- [ ] **CRITICAL**: Fix WinRM SSL enforcement in Remote PowerShell scripts
- [ ] **HIGH**: Validate `--security-level` against whitelist (BASIC/HIGH/VERYHIGH/MAXIMUM) with clear usage error
- [ ] **HIGH**: Validate `--report-file` / `--log-file` paths (writable, no traversal) before run starts
- [ ] **HIGH**: Check temp-file creation failure and abort with clear error
- [ ] **HIGH**: Split `audit_hsts_headers` and other >200-line functions into focused helpers (<50 lines each)
- [ ] **HIGH**: Reduce nesting >4 levels with guard clauses
- [ ] **HIGH**: Establish one consistent error/exit-code pattern; document it in `docs/TESTING.md`

**Acceptance:** Re-run `/code-review` — no HIGH findings remain.

### Phase D: JSON Report Enhancement
**Goal:** Audit-trail-friendly reports, backward compatible.

- [ ] Add `script_version` field (source of truth: `VERSION`)
- [ ] Add `tested_at` ISO-8601 timestamp field alongside existing `timestamp`
- [ ] Update `docs/JSON_SCHEMA.md`; add round-trip test in `test_report_file.sh`

**Acceptance:** New fields present in report output; existing parsers unaffected.

### Phase E: Documentation Consolidation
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

## Next Steps

1. **Phase A** — CI completeness (fast win, protects everything after)
2. **Phase B** — Windows test parity (TDD)
3. **Phase C** — Review remediation
4. **Phase D** — JSON report fields
5. **Phase E** — Docs cleanup

---

1. ✅ Phase 1: Enhanced `confirm_configure` - Interactive prompt fully tested
2. ✅ Phase 2: `load_config` - Integration tests complete
3. ✅ Phase 3: `--report-file` - JSON output fully verified
4. ✅ Phase 4: `--custom-paths-file` - Path loading verified
5. ✅ Phase 5: Full test suite - 102+ tests passing with 100% success rate
