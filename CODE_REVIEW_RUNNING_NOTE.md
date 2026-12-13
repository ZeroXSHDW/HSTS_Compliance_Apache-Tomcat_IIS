# Code Review Run Notes: 2026-12-13

## Changes Applied

### Unix Script (src/unix/UpdateTomcatHstsUnix.sh)
1. **Race condition fix** (lines 1743-1760): Replaced process-global `CONFIRMED` variable with file-based lock using `mkdir` atomic operation and `.locked` marker file
2. **json_escape validation** (line 1088): Added `[[ -n "$raw" ]] || return 1` input validation; prefers `jq -R .` for proper JSON encoding
3. **Path validation --report-file** (lines 1833-1835): Added `validate_file_path "$REPORT_FILE" "report-file"` with `exit 2` on failure
4. **Path validation --log-file** (lines 1877-1879): Added `validate_file_path "$LOG_FILE" "log-file"` with `exit 2` on failure

### Windows Remote Scripts
5. **Remote_UpdateTomcatHstsWin.ps1**: 
   - Security level: replaced hardcoded magic numbers with `Set-HstsSecurityLevel` from shared library
   - ValidateScript on `$TomcatConfPath` parameter
   - WinRM SSL: already had `UseSSL=$true` (pre-existing)
   
6. **Remote_UpdateIisHstsWin.ps1**:
   - Security level: replaced hardcoded magic numbers with `Set-HstsSecurityLevel` from shared library
   - ValidateScript on `$ConfigPath` parameter
   - XXE protection: added `[xml]::DisableEntityExpansion([xml]::new())`

### Windows Main Scripts
7. **UpdateTomcatHstsWin.ps1**: Added `[xml]::DisableEntityExpansion([xml]::new()) | Out-Null` before XML type accelerator
8. **UpdateIisHstsWin.ps1**: Added `[xml]::DisableEntityExpansion([xml]::new()) | Out-Null` before XML type accelerator

## Files Modified (6 total)
- src/unix/UpdateTomcatHstsUnix.sh
- src/windows/Remote_UpdateTomcatHstsWin.ps1
- src/windows/Remote_UpdateIisHstsWin.ps1
- src/windows/UpdateTomcatHstsWin.ps1
- src/windows/UpdateIisHstsWin.ps1
- FIX_SUMMARY.md (created)
- CODE_REVIEW_RUNNING_NOTE.md (created)

## Remaining Issues (for future work)
1. Monolithic main() function refactoring (~2152 lines)
2. Deep nesting in apply_compliant_hsts() (lines 790-939)
3. Error handling inconsistency standardization
4. Unit test creation for core functions
5. Documentation improvements for complex logic

## Test Recommendation
Run existing tests to verify no regressions:
```bash
bash tests/unix/test_inline_args.sh
bash tests/unix/test_confirm_configure.sh
bash tests/unix/test_report_file.sh
```