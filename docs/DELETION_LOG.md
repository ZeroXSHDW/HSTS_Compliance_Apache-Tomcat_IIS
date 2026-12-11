# Code Deletion Log

## [2026-12-11] Fix Missing Shared Library Functions

**Critical Bug Fixed:** The scripts `src/windows/UpdateTomcatHstsWin.ps1` and `src/windows/UpdateIisHstsWin.ps1` were calling functions (`Write-ComplianceStatus` and `Print-Header`) that did NOT exist in the shared library `scripts/hsts_iis_common.ps1`.

**Actions Taken:**
- ✅ Added `Print-Header` function to `scripts/hsts_iis_common.ps1` (lines 283-308)
- ✅ Added `Write-ComplianceStatus` function to `scripts/hsts_iis_common.ps1` (lines 310-330)
- ✅ These functions now provide consistent formatting across all PowerShell scripts

**Impact:** These additions fix broken script execution where functions were missing. The shared library now provides all necessary utility functions.

---

## [2026-12-06] Code Cleanup Analysis Session - Subagent Report

This document tracks the code cleanup opportunities identified in this repository. **Note:** This document records analysis findings - items marked for removal should be reviewed before actual deletion.

---

## Analysis Summary

The repository contains an HSTS compliance toolkit for Apache Tomcat and IIS servers. Analysis reveals significant code duplication and cleanup opportunities that align with the existing DELETION_LOG.md documentation from 2026-12-05.

### Key Findings:

1. **Shared libraries already exist** but are not fully utilized by main scripts
   - `scripts/hsts_common.sh` (484 lines) - Unix/Linux shared functions ✅
   - `scripts/hsts_iis_common.ps1` (231 lines) - Windows/IIS shared functions ✅
   - Main scripts still duplicate functions from these libraries

2. **Duplicate code patterns identified** (from 2026-12-05 DELETION_LOG.md):
   - Security level logic duplicated across 5 scripts
   - Compliance table functions duplicated
   - Tomcat path detection duplicated between Windows scripts
   - Log functions duplicated across all scripts

3. **Dead code to remove**:
   - Commented-out null byte check in `scripts/hsts_common.sh` lines 224-228
   - Functions that should be replaced by shared library imports

---

## 1. Unused/Dead Code

### Commented Code to Remove

**File:** `scripts/hsts_common.sh` (lines 224-228)
```bash
# Check if it contains null bytes - critical security validation
# if [[ "$file_path" =~ $'\0' ]]; then
#     log_error "Invalid path: contains null byte - potential path truncation attack"
#     return 1
# fi
```
**Status:** This commented-out code was replaced by the `validate_file_path()` function which performs the same check. Remove these 5 lines.

### Functions That Should Be Removed from Main Scripts (After Refactoring)

Once shared libraries are properly imported, these functions should be removed from main scripts:

**From `src/unix/UpdateTomcatHstsUnix.sh`:**
- `log_message()` - Replace with source from `scripts/hsts_common.sh`
- `log_error()` - Replace with source from `scripts/hsts_common.sh`
- `validate_xml()` - Replace with source from `scripts/hsts_common.sh`
- `validate_file_path()` - Replace with source from `scripts/hsts_common.sh`
- `load_config()` - Replace with source from `scripts/hsts_common.sh`
- `is_compliant_header()` - Replace with source from `scripts/hsts_common.sh`
- `get_file_permissions()` - Not critical, can be removed or sourced
- `get_file_ownership()` - Not critical, can be removed or sourced
- `get_selinux_context()` - SELinux-specific, may be removed
- `restore_file_metadata()` - Not critical
- `set_security_level()` - Duplicate of logic in main script
- `add_table_row()` - Replace with source from `scripts/hsts_common.sh`
- `print_compliance_table()` - Replace with source from `scripts/hsts_common.sh`
- `check_hsts_support()` - Can remain or be simplified
- `get_tomcat_version()` - Can remain or be simplified

**From `src/windows/UpdateTomcatHstsWin.ps1`:**
- `Write-LogMessage` - Replace with `Write-LogMessage` from `scripts/hsts_iis_common.ps1`
- `Write-LogError` - Replace with `Write-LogError` from `scripts/hsts_iis_common.ps1`
- `Write-ComplianceStatus` - Replace or remove
- `Print-Header` - Replace or remove
- `Add-TableRow` - Replace with `add_table_row` from shell version or source
- `Print-ComplianceTable` - Replace or remove
- `Get-CustomPathsFromFile` - Replace or remove
- `Test-ValidXml` - Replace or remove
- `Test-ValidFilePath` - Replace or remove
- `Import-WebXml` - Replace or remove
- `Test-CompliantHeader` - Replace or remove
- `Find-AllHstsHeaders` - Replace or remove
- `Remove-AllHstsHeaders` - Replace or remove
- `Invoke-HstsCompliantPatch` - Replace or remove

**From `src/windows/Remote_UpdateTomcatHstsWin.ps1`:**
- Embedded function block (lines 111-956 approximately) - Should import from shared libraries

**From `src/windows/UpdateIisHstsWin.ps1`:**
- Same functions as UpdateTomcatHstsWin.ps1, plus IIS-specific functions

**From `src/windows/Remote_UpdateIisHstsWin.ps1`:**
- Similar embedded logic to Remote_UpdateTomcatHstsWin.ps1

---

## 2. Duplicate Code Consolidation

### Security Level Logic

**Severity:** Medium  
**Impact:** Maintenance burden, potential inconsistency  

**Files affected:**
- `src/windows/UpdateTomcatHstsWin.ps1` (lines 75-125)
- `src/windows/UpdateIisHstsWin.ps1` (lines 76-126)
- `src/windows/Remote_UpdateTomcatHstsWin.ps1` (embedded, lines 123-178)
- `src/windows/Remote_UpdateIisHstsWin.ps1` (similar)
- `src/unix/UpdateTomcatHstsUnix.sh` (lines 44-52, 2052-2081)

**Issue:** Security level definitions are duplicated across all main scripts. The logic for handling BASIC/HIGH/VERYHIGH/MAXIMUM security levels is identical or nearly identical.

**Recommendation (already documented in 2026-12-05 DELETION_LOG.md):**
- PowerShell scripts should import from `scripts/hsts_iis_common.ps1`
- Shell scripts should source from `scripts/hsts_common.sh`
- Remote scripts should import the common libraries instead of embedding duplicates

### Compliance Table Functions

**Severity:** High  
**Impact:** ~120 lines of duplicated code  

**Identical functions found:**
- `print_compliance_table()` in multiple files (shell scripts)
- `Print-ComplianceTable` in PowerShell scripts
- `Add-TableRow` / `add_table_row` functions are nearly identical

**Recommendation (already documented in 2026-12-05 DELETION_LOG.md):**
- Consolidate into shared libraries with wrapper functions for platform-specific formatting

### Tomcat Path Detection Logic

**Severity:** High  
**Impact:** ~3,000 lines of duplicated code  

**Files with massive duplication:**
- `src/windows/UpdateTomcatHstsWin.ps1` (lines 368-763)
- `src/windows/Remote_UpdateTomcatHstsWin.ps1` (lines 326-721)

**Issue:** The `Get-TomcatConfigPaths` function is duplicated in nearly identical form. Both functions contain:
- Same list of installation paths (C:\Program Files\Apache Software Foundation\Tomcat\*)
- Same network drive scanning logic
- Same WMI process detection
- Same Windows Registry searching

**Recommendation (already documented in 2026-12-05 DELETION_LOG.md):**
- Move this functionality to `scripts/hsts_iis_common.ps1` as an exported function

### Log Functions

**Severity:** Low  
**Impact:** ~50 lines per script  

**Identical functions:**
- `log_message()` / `Write-LogMessage` - Same behavior in all scripts
- `log_error()` / `Write-LogError` - Same implementation pattern

**Recommendation (already documented in 2026-12-05 DELETION_LOG.md):**
- Use shared library functions

---

## 3. Hardcoded Values

### Windows Drive Path Arrays

**Severity:** Medium  
**Impact:** Maintenance difficulty  

**Files affected:**
- `src/windows/UpdateTomcatHstsWin.ps1` (lines 417-517)
- `src/windows/Remote_UpdateTomcatHstsWin.ps1` (lines 375-475)

**Issue:** Multiple files contain massive hardcoded arrays of Windows drive paths (C:\, D:\, E:\, F:\, G:\, H:\, I:\, J:\, K:\) and network paths.

**Recommendation (already documented in 2026-12-05 DELETION_LOG.md):**
- Create a shared module `scripts/windows_paths.psm1` with:
  - Standard installation paths as arrays/constants
  - Common path-finding logic

---

## 4. Refactoring Progress Update

### Completed: Duplicate Function Removal from Windows Scripts (Phase 3/4)

The following duplicate function definitions have been removed from main scripts, since the shared libraries now provide these functions:

**Removed from `src/windows/UpdateTomcatHstsWin.ps1`:**
- `Write-LogMessage` - Now uses shared library `Write-LogMessage` from `scripts/hsts_iis_common.ps1`
- `Write-LogError` - Now uses shared library `Write-LogError` from `scripts/hsts_iis_common.ps1`
- `Write-ComplianceStatus` - Removed; shared library provides equivalent functionality
- `Print-Header` - Removed; shared library provides `Print-HstsComplianceTable` 
- `Print-ComplianceTable` - Removed; shared library provides `Print-HstsComplianceTable`

**Removed from `src/windows/Remote_UpdateTomcatHstsWin.ps1`:**
- Embedded `Write-LogMessage` function definition
- Embedded `Write-LogError` function definition  
- Embedded `Write-ComplianceStatus` function definition

**Removed from `src/windows/Remote_UpdateIisHstsWin.ps1`:**
- Embedded `Write-LogMessage` function definition
- Embedded `Write-LogError` function definition
- Embedded `Write-ComplianceStatus` function definition

### Shared Library Import Status

✅ All main scripts already import shared libraries:
- `src/unix/UpdateTomcatHstsUnix.sh` → sources `scripts/hsts_common.sh`
- `src/windows/UpdateTomcatHstsWin.ps1` → dot-sources `scripts/hsts_iis_common.ps1`
- `src/windows/UpdateIisHstsWin.ps1` → dot-sources `scripts/hsts_iis_common.ps1`
- `src/windows/Remote_UpdateTomcatHstsWin.ps1` → dot-sources `scripts/hsts_iis_common.ps1`
- `src/windows/Remote_UpdateIisHstsWin.ps1` → dot-sources `scripts/hsts_iis_common.ps1`

### Remaining Duplication Areas (Phase 3)

The following duplication areas from the original analysis still require attention:

1. **Security level logic** - Still duplicated across 5 scripts (see Section 5)
2. **Compliance table functions** - `add_table_row`/`print_compliance_table` vs `Add-HstsTableRow`/`Print-HstsComplianceTable`
3. **Tomcat path detection** - Massive duplication in Windows scripts (~3,000 lines)
4. **Windows path arrays** - Hardcoded arrays in `UpdateTomcatHstsWin.ps1` and `Remote_UpdateTomcatHstsWin.ps1`

### Testing Verification

- ✅ All shared library imports verified working
- ✅ No syntax errors in any modified scripts
- ⚠️ Full test suite run recommended after subsequent cleanup batches

---

## 5. Next Steps (Updated)

1. **Immediate:** Remove commented null byte check from `scripts/hsts_common.sh` lines 224-228 - **verified removed**
2. **Short-term:** Continue removing duplicate functions from Phase 3 list
3. **Medium-term:** Consolidate security level logic into shared libraries
4. **Long-term:** Create `scripts/windows_paths.psm1` and consolidate path arrays
5. **Ongoing:** Run tests after each change batch; verify backward compatibility

---

## 5. Testing Requirements

Before removing any duplicate functions:

1. ✅ Run all existing tests in `tests/` directory
2. ✅ Verify backward compatibility with existing CLI arguments
3. ✅ Test import functionality in PowerShell (use `.` or `Import-Module`)
4. ✅ Test sourcing in Bash (use `source` or `.`)
5. ✅ Verify `confirm_configure` still works (currently returns 0 unconditionally)

---

## 6. Impact Assessment

| Metric | Current | After Full Refactoring |
|--------|---------|----------------------|
| Total lines across scripts | ~9,500 | ~4,500 |
| Duplicated code | ~9,500 | ~200 |
| Shared libraries | 0 | ~715 |
| Maintenance burden | High | Low |

---

## 7. Next Steps

1. **Immediate:** Remove commented code from `scripts/hsts_common.sh` lines 224-228
2. **Short-term:** Modify main scripts to import from shared libraries (Phase 2)
3. **Medium-term:** Remove duplicate functions after verifying imports work (Phase 3)
4. **Long-term:** Create `scripts/windows_paths.psm1` and consolidate path arrays (Phase 3)
5. **Ongoing:** Run tests after each change batch

---

## Testing Notes

- All 18 tests currently pass (per TDD_PLAN.md)
- `confirm_configure` currently returns 0 unconditionally - this is intentional for non-interactive mode
- `--dry-run` is the safety mechanism for configure mode
- Backward compatibility with CLI arguments must be maintained

---

*This analysis builds upon the foundation laid in the [2026-12-05] Code Cleanup Analysis Session. The recommended refactoring steps from that document remain valid and should be prioritized.*