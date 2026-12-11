# HSTS Compliance - Next Steps Plan

## Overview
This plan outlines the recommended enhancements following the completion of the TDD phase (100% function coverage, 80+ tests passing).

## Current State ✅
- **100% function coverage**: All 28 functions exercised
- **100% CLI flag coverage**: All 10 flags tested
- **80 test scenarios** across 8 test files
- **100% test pass rate**

## Recommended Enhancements 📋

### Phase 1: Interactive Prompt for `confirm_configure` (HIGH Priority)
**Status**: Currently `confirm_configure()` always returns 0 unconditionally

**Goal**: Add actual interactive prompt with yes/no handling while maintaining backward compatibility

**Tasks**:
1. Enhance `confirm_configure()` in `src/unix/UpdateTomcatHstsUnix.sh` to:
   - Add `read -p` prompt when `NON_INTERACTIVE` is not set and `--dry-run` is not used
   - Handle `[yY][eE][sS]/[yY]` → return 0 (proceed)
   - Handle other input → return 1 (abort)
   - Ensure `--dry-run` always bypasses prompting
   - Ensure `NON_INTERACTIVE=true` environment variable bypasses prompting

2. Add test cases in `tests/unix/test_confirm_configure.sh`:
   - User responds "yes" → function returns 0
   - User responds "no" → function returns non-zero
   - User responds invalid input → function handles gracefully
   - `--dry-run` bypass verification
   - `NON_INTERACTIVE=true` bypass verification

**Rationale**: Current implementation defeats the purpose of interactive confirmation. This enhancement adds real user prompting while maintaining backward compatibility through environment flags.

### Phase 2: Windows Scripts Parity (MEDIUM Priority)
**Goal**: Achieve test coverage parity between Unix and Windows scripts

**Current State**: Windows PowerShell scripts exist but lack test suites

**Tasks**:
1. Create test suite for `UpdateTomcatHstsWin.ps1` following the Unix test pattern
2. Test key functions:
   - `Get-CustomPathsFromFile`
   - `Get-TomcatConfigPaths`
   - `Get-TomcatVersion`
   - `Test-HstsSupport`
   - `Find-WebXmlFiles`
   - `Import-WebXml`
   - `Test-FilterCompliant`
   - `Test-CompliantHsts`
   - `Remove-AllHstsConfigs`
   - `Invoke-HstsCompliantPatch`
   - `Test-HstsConfiguration`
   - `Test-PreFlightChecks`
   - `New-ConfigBackup`

3. Add equivalent tests for `UpdateIisHstsWin.ps1`

**Rationale**: Ensures both platforms have equal testing coverage and reliability.

### Phase 3: `--all` Flag Comprehensive Testing (LOW Priority)
**Goal**: Test the `-All` / `--all` flag functionality across all modes

**Tasks**:
1. Verify `-All` flag behavior:
   - Audit mode: Should proceed without prompting
   - Configure mode: Should auto-approve all changes (similar to `-Force`)
   - Dry-run with `-All`: Should preview all changes without writing

2. Add test scenarios:
   - `-All` in audit mode
   - `-All` in configure mode (with `-DryRun`)
   - `-All` combined with `-Force`
   - `-All` without privileges warning

**Rationale**: The `-All` flag exists in the Windows scripts but lacks comprehensive testing.

### Phase 4: Non-Existent Tomcat Installation Detection (LOW Priority)
**Goal**: Enhance error handling when Tomcat is not found

**Tasks**:
1. Improve `Get-TomcatConfigPaths` error handling when no Tomcat installations are found
2. Add clear error messages suggesting common installation paths
3. Add test scenarios for:
   - No Tomcat installed on system
   - Invalid/custom paths that don't exist
   - Environment variables pointing to non-existent directories

**Rationale**: Better user experience when Tomcat is not detected.

### Phase 5: JSON Report Enhancement (MEDIUM Priority)
**Goal**: Enhance `--report-file` JSON output with additional fields

**Current State**: Report file JSON output is verified but could be enriched

**Tasks**:
1. Add `tested_at` timestamp to JSON report
2. Add `shell_version` or `platform` information
3. Add `script_version` field to JSON output
4. Verify backward compatibility with existing report parsing

**Rationale**: Enhanced reporting aids in audit trails and CI/CD integration.

### Phase 6: CI/CD Pipeline Integration (MEDIUM Priority)
**Goal**: Integrate test suite into CI/CD pipeline

**Tasks**:
1. Add GitHub Actions workflow for test execution
2. Add coverage report generation and upload
3. Set up test result badges
4. Configure automatic test runs on pull requests

**Rationale**: Ensures continuous test validation and regression prevention.

## Success Metrics 📊

| Metric | Current | Target |
|--------|---------|--------|
| Function coverage | 100% | 100% (maintain) |
| CLI flag coverage | 100% | 100% (maintain) |
| Test pass rate | 100% | 100% (maintain) |
| Interactive prompt | Not implemented | Implemented with bypass |
| Windows test coverage | ~0% | 80+ tests |
| `-All` flag tested | Basic | Comprehensive |
| CI/CD integration | None | GitHub Actions |

## Risk Assessment

### Low Risk
- Enhanced `confirm_configure` with backward-compatible bypass flags
- Additional test scenarios for existing functionality
- JSON report field additions (backward compatible)

### Medium Risk
- Windows script test creation (new test files, may reveal existing issues)
- `-All` flag behavior changes (ensure no regressions)

### High Risk
- None identified - all changes are additive or enhancements

## Next Steps Execution Order

1. **Immediately**: Enhance `confirm_configure` with interactive prompt
2. **This week**: Create Windows test suites for core functions
3. **Next sprint**: Implement `-All` flag comprehensive testing
4. **Next month**: Add non-existent Tomcat detection improvements
5. **Quarterly**: CI/CD pipeline integration

## Related Files

- `PLAN.md` - Original project plan (phases 1-6 completed)
- `TDD_PLAN.md` - TDD implementation plan (all phases completed)
- `TDD_COVERAGE_REPORT.md` - Test coverage report with recommendations
- `TEST_COVERAGE_REPORT.md` - Detailed function and scenario coverage
- `src/unix/UpdateTomcatHstsUnix.sh` - Main Unix script (needs `confirm_configure` enhancement)
- `src/windows/UpdateTomcatHstsWin.ps1` - Windows PowerShell script (needs test coverage)
- `src/windows/UpdateIisHstsWin.ps1` - IIS Windows script (needs test coverage)
- `tests/unix/test_confirm_configure.sh` - Existing confirm configure tests
- `tests/unix/test_all.ps1` (proposed) - Proposed Windows test suite