# Code Deletion Log

## [2026-12-05] Code Cleanup Analysis Session

### Analysis Summary

This document tracks the code cleanup opportunities identified in this repository. **Note:** This is an analysis report - items marked for removal should be reviewed before actual deletion.

---

## Unused/Duplicate Code Areas Identified

### 1. Duplicate Security Level Logic

**Severity:** Medium
**Impact:** Maintenance burden, potential inconsistency

**Files Affected:**
- `src/windows/UpdateTomcatHstsWin.ps1` (lines 75-125)
- `src/windows/UpdateIisHstsWin.ps1` (lines 76-126)
- `src/unix/UpdateTomcatHstsUnix.sh` (lines 44-52, 2052-2081)
- `src/windows/Remote_UpdateTomcatHstsWin.ps1` (embedded function, lines 123-178)
- `src/windows/Remote_UpdateIisHstsWin.ps1` (similar embedded logic)

**Issue:** Security level definitions are duplicated across all main scripts. The logic for handling BASIC/HIGH/VERYHIGH/MAXIMUM security levels is identical or nearly identical.

**Recommendation:** 
- PowerShell scripts should import from `scripts/hsts_iis_common.ps1`
- Shell scripts should source from `scripts/hsts_common.sh`
- Remote scripts should import the common libraries instead of embedding duplicates

---

### 2. Duplicate Compliance Table Functions

**Severity:** High
**Impact:** ~120 lines of duplicated code

**Identical Functions Found:**
- `print_compliance_table()` in multiple files (shell scripts)
- `Print-ComplianceTable` in PowerShell scripts
- `Add-TableRow` / `add_table_row` functions are nearly identical

**Recommendation:** Consolidate into shared libraries with wrapper functions for platform-specific formatting.

---

### 3. Duplicate Tomcat Path Detection Logic

**Severity:** High
**Impact:** ~3,000 lines of duplicated code

**Files with Massive Duplication:**
- `src/windows/UpdateTomcatHstsWin.ps1` (lines 368-763)
- `src/windows/Remote_UpdateTomcatHstsWin.ps1` (lines 326-721)

**Issue:** The `Get-TomcatConfigPaths` function is duplicated in nearly identical form. Both functions contain:
- Same list of installation paths (C:\Program Files\Apache Software Foundation\Tomcat\*)
- Same network drive scanning logic
- Same WMI process detection
- Same Windows Registry searching

**Recommendation:** Move this functionality to `scripts/hsts_iis_common.ps1` as an exported function.

---

### 4. Duplicate Log Functions

**Severity:** Low
**Impact:** ~50 lines per script

**Identical Functions:**
- `log_message()` / `Write-LogMessage` - Same behavior in all scripts
- `log_error()` / `Write-LogError` - Same implementation pattern

**Recommendation:** Use shared library functions.

---

### 5. Unused/Commented Code

**Severity:** Low
**Impact:** Reduced readability

**Locations:**
- `scripts/hsts_common.sh` lines 224-228: Commented out null byte check (already exists in PowerShell versions)
- `REFACTORING-SUMMARY.md` exists but may be superseded by newer documentation

---

### 6. Potentially Dead Code in Unix Script

**Severity:** Medium
**Impact:** Code bloat

**Lines 805-814 in `src/unix/UpdateTomcatHstsUnix.sh`:**
```bash
# Check if file is XML (check both original and cleaned content for robustness)
local is_xml=0
local first_line_config=$(echo "$config_content" | head -n 1)
local first_line_cleaned=$(echo "$cleaned_content" | head -n 1)

if echo "$first_line_config" | grep -q "<?xml" 2>/dev/null; then
    is_xml=1
elif echo "$first_line_cleaned" | grep -q "<?xml" 2>/dev/null; then
    is_xml=1
fi
```

**Issue:** After `remove_all_hsts_configs` runs, `cleaned_content` is generated. The first check (`first_line_config`) is redundant since we're processing `cleaned_content` next. The second check is sufficient.

---

### 7. Large Hardcoded Arrays

**Severity:** Medium
**Impact:** Maintenance difficulty

**Issue:** Multiple files contain massive hardcoded arrays of Windows drive paths (C:\, D:\, E:\, F:\, G:\, H:\, I:\, J:\, K:\) and network paths.

**Files Affected:**
- `src/windows/UpdateTomcatHstsWin.ps1` (lines 417-517)
- `src/windows/Remote_UpdateTomcatHstsWin.ps1` (lines 375-475)
- `src/unix/UpdateTomcatHstsUnix.sh` (no such arrays, uses pattern-based search)

**Recommendation:** Create a shared constant/config file or generate these dynamically.

---

## Recommended Refactoring Steps

### Phase 1: Create Shared Libraries (Already Done)

✅ `scripts/hsts_common.sh` - Unix/Linux shared functions (484 lines)
✅ `scripts/hsts_iis_common.ps1` - Windows/IIS shared functions (231 lines)

### Phase 2: Remove Duplicates from Main Scripts

**[ ]** Modify `src/windows/UpdateTomcatHstsWin.ps1` to import from `hsts_iis_common.ps1`
- Remove duplicate functions: `Write-LogMessage`, `Write-LogError`, `Write-ComplianceStatus`, `Print-Header`, `Add-TableRow`, `Print-ComplianceTable`, `Get-CustomPathsFromFile`, `Test-ValidXml`, `Test-ValidFilePath`, `Import-WebXml`, `Test-CompliantHeader`, `Find-AllHstsHeaders`, `Test-HstsHeaders`, `Remove-AllHstsHeaders`, `Invoke-HstsCompliantPatch`

**[ ]** Modify `src/windows/UpdateIisHstsWin.ps1` to import from `hsts_iis_common.ps1`
- Same functions as above, plus `Get-IisVersion`, `Find-IisWebConfigFiles`, `Test-CompliantHeader`

**[ ]** Modify `src/unix/UpdateTomcatHstsUnix.sh` to source from `hsts_common.sh`
- Remove: `log_message`, `log_error`, `validate_xml`, `validate_file_path`, `load_config`, `is_compliant_header`, `get_file_permissions`, `get_file_ownership`, `get_selinux_context`, `restore_file_metadata`, `set_security_level`, `add_table_row`, `print_compliance_table`, `check_hsts_support`, `get_tomcat_version`

**[ ]** Modify `src/windows/Remote_UpdateTomcatHstsWin.ps1` to import shared functions
- Remove embedded duplicates (lines 111-956 approximately)

### Phase 3: Consolidate Windows Paths

**[ ]** Create shared module `scripts/windows_paths.psm1` with:
- Standard installation paths as arrays/constants
- Common path-finding logic

### Phase 4: Code Cleanup

**[ ]** Remove commented code blocks
- `scripts/hsts_common.sh` lines 224-228 (commented null byte check)

---

## File Sizes Analysis

| File | Lines | Complexity | Status |
|------|-------|------------|--------|
| `src/windows/UpdateTomcatHstsWin.ps1` | 2001 | High | ⚠️ Duplicates |
| `src/unix/UpdateTomcatHstsUnix.sh` | 2335 | High | ⚠️ Duplicates |
| `src/windows/Remote_UpdateTomcatHstsWin.ps1` | 1823 | High | ⚠️ Duplicates |
| `src/windows/UpdateIisHstsWin.ps1` | 1734 | Medium | ⚠️ Duplicates |
| `src/windows/Remote_UpdateIisHstsWin.ps1` | 1459 | Medium | ⚠️ Duplicates |
| `scripts/hsts_common.sh` | 484 | Low | ✅ Shared |
| `scripts/hsts_iis_common.ps1` | 231 | Low | ✅ Shared |

**Total Duplicated Code:** ~9,500 lines across main scripts
**Shared Library Code:** ~715 lines

---

## Impact Assessment

| Metric | Before | After (Estimated) |
|--------|--------|-------------------|
| Total lines across scripts | ~9,500 | ~4,500 |
| Duplicated code | ~9,500 | ~200 |
| Shared libraries | 0 | ~715 |
| Maintenance burden | High | Low |

---

## Testing Requirements

Before removing any duplicate functions:
1. Run all existing tests in `tests/` directory
2. Verify backward compatibility with existing CLI arguments
3. Test import functionality in PowerShell (use `.` or `Import-Module`)
4. Test sourcing in Bash (use `source` or `.`)

---

## Notes

- The `REFACTORING-SUMMARY.md` file already documents the intended solution - this deletion log tracks what remains to be done
- All test scripts should continue to work after refactoring
- Backward compatibility with CLI arguments must be maintained