# HSTS Compliance - Project Plan

## Overview
This project provides automated scripts to audit and configure HSTS (HTTP Strict Transport Security) headers in Apache Tomcat and Microsoft IIS servers following OWASP best practices.

**Current Version**: 1.0.0  
**Test Coverage**: 18/18 tests passing (but gaps identified for 80%+ comprehensive coverage)

---

## Current State Analysis

### Scripts
- **Unix**: `src/unix/UpdateTomcatHstsUnix.sh` - Main HSTS audit/configure script
- **Windows**: `src/windows/UpdateTomcatHstsWin.ps1`, `UpdateIisHstsWin.ps1`
- **Shared Libraries**: 
  - `scripts/hsts_common.sh` (Unix common functions)
  - `scripts/hsts_iis_common.ps1` (Windows common functions)

### Test Suite
- `tests/unix/test_hsts_unix.sh` - 18 tests currently passing
- Tests cover: audit mode, configure mode, dry-run, XML validation, backup, JSON reporting, multiple security levels

### TDD Plan Gaps (from TDD_PLAN.md)
1. **load_config** - Not tested with system config mocks
2. **confirm_configure** - Interactive prompt bypassed; needs actual prompt tests
3. **--report-file** output - Needs more thorough JSON content verification
4. **--custom-paths-file** - Path loading verification

---

## Implementation Plan

### Phase 1: Enhance `confirm_configure` Function (RED - Test First)

**Goal**: Add actual interactive prompt tests to `confirm_configure`

**Current Issue**: `confirm_configure` returns 0 unconditionally when non-interactive or dry-run. Tests bypass via `--dry-run` or `NON_INTERACTIVE=true`.

**Test Cases to Add** (in `tests/unix/test_hsts_unix.sh`):
- Test Case 1.1: User responds "yes" to confirmation prompt - expected: function returns 0
- Test Case 1.2: User responds "no" to confirmation prompt - expected: function returns non-zero

**Implementation** (in `src/unix/UpdateTomcatHstsUnix.sh`):
- Enhance `confirm_configure` to actually prompt user when in interactive mode
- Support `NON_INTERACTIVE=true` env var to skip prompt (proceed with warning)
- Support `--dry-run` to always proceed

### Phase 2: `load_config` Function Testing

**Goal**: Add system config mock tests for `load_config`

**Test Cases**:
- Create mock config file at `/tmp/test_etc_default_tomcat9` with `CATALINA_BASE=/opt/tomcat9`
- Run script with `--custom-conf` pointing to mock path
- Verify config is loaded correctly

**Implementation**: 
- Test that `load_config` properly validates and loads system config files
- Add edge cases for empty files, invalid paths, permission denied

### Phase 3: `--report-file` Output Enhancement

**Goal**: Verify JSON content matches expectations for `--report-file` output

**Current Status**: Tests exist and pass, but need more thorough JSON content verification

**Test Cases**:
- Verify JSON output contains: `hostname`, `overall_status`, per-file results
- Verify JSON structure matches expected schema
- Test CSV and text output formats as well

### Phase 4: `--custom-paths-file` Verification

**Goal**: Verify path loading from custom paths file

**Test Cases**:
- Create file with multiple paths (one per line)
- Run script with `--custom-paths-file` 
- Verify all paths are processed

### Phase 5: Full Test Suite Run

**Goal**: Achieve 80%+ test coverage

**Steps**:
1. Run all existing tests
2. Verify coverage report shows improvement
3. Address any failing tests
4. Ensure all edge cases covered

---

## Detailed Task List

### Task 1: Enhance `confirm_configure` in `UpdateTomcatHstsUnix.sh`
- [ ] Modify `confirm_configure()` function to add interactive prompt
- [ ] Add `NON_INTERACTIVE` environment variable support
- [ ] Ensure `--dry-run` always proceeds without prompting
- [ ] Test all response scenarios (yes, no, empty, invalid)

### Task 2: Add `load_config` System Config Tests
- [ ] Create test mock for `/etc/default/tomcat*` format
- [ ] Add test that simulates loading system config
- [ ] Verify config path validation works correctly
- [ ] Test edge cases (empty file, invalid XML, permissions)

### Task 3: Enhance `--report-file` JSON Output
- [ ] Verify JSON contains required fields: `hostname`, `overall_status`
- [ ] Add per-file compliance details to JSON report
- [ ] Ensure JSON schema is consistent across runs
- [ ] Test CSV and text output formats

### Task 4: `--custom-paths-file` Verification
- [ ] Create test with multiple custom paths in file
- [ ] Verify each path is processed independently
- [ ] Test mixed custom paths (some valid, some invalid)
- [ ] Verify error handling for non-existent paths

### Task 5: Run Full Test Suite
- [ ] Execute `sudo ./tests/unix/run_all_tests.sh`
- [ ] Verify all 18+ tests pass
- [ ] Generate coverage report
- [ ] Achieve 80%+ coverage

### Task 6: Windows Scripts Parity
- [ ] Review Windows scripts for similar gaps
- [ ] Add equivalent tests for PowerShell scripts
- [ ] Verify `confirm_configure` equivalent works
- [ ] Test `--report-file` output formats

---

## Success Metrics

- [ ] All tests pass (target: 25+ tests covering all gaps)
- [ ] Coverage report shows 80%+ coverage
- [ ] `confirm_configure` has proper interactive prompt
- [ ] `load_config` tested with system config mocks
- [ ] `--report-file` JSON output is thorough and consistent
- [ ] `--custom-paths-file` path loading verified
- [ ] No security vulnerabilities introduced
- [ ] All edge cases handled (empty files, invalid XML, permissions, etc.)

---

## Risk Assessment

### Low Risk
- Inline argument forms already tested and passing
- Basic security level handling working

### Medium Risk
- `confirm_configure` changes could affect non-interactive workflows
- `load_config` changes could affect path validation logic

### High Risk
- None identified - all changes are additive (adding tests, enhancing existing functions)

---

## Dependencies

- Bash shell (for Unix scripts)
- `xmllint` for XML validation (optional but recommended)
- Java 8+ for Tomcat detection
- Root/sudo access for configuration changes
- PowerShell 5.1+ (for Windows scripts)
- WebAdministration module (for IIS)

---

## Next Steps

1. Start with Phase 1: Enhance `confirm_configure` function
2. Add test cases for yes/no responses
3. Implement the interactive prompt
4. Test all response scenarios
5. Move to Phase 2: `load_config` testing
6. Continue through all phases
7. Final verification run