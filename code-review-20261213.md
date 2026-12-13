# Code Review Report: HSTS Compliance Scripts (Updated 2026-12-13)

## Executive Summary

This code review examines the current state of the HSTS Compliance Apache-Tomcat-IIS repository. Following the 2026-12-11 review, several critical issues have been addressed, but several CRITICAL and HIGH severity issues remain that block production use.

**Overall Assessment:** Progress has been made on many HIGH severity items from the prior review, but CRITICAL security issues remain. The overall grade is **B-** - significantly improved but with remaining security concerns.

---

## Security Issues (CRITICAL)

### ❌ Race Condition in Confirmation Bypass Logic (CRITICAL)

**File:** `src/unix/UpdateTomcatHstsUnix.sh:1743-1748`

**Issue:** The `CONFIRMED` variable check and set operation create a race condition for concurrent invocations. Multiple processes can both pass the `-z "${CONFIRMED:-}"` check and prompt twice, or one process can set `CONFIRMED=1` after another's `confirm_configure` already ran.

**Current Code (lines 1743-1748):**
```bash
if [[ "$DRY_RUN" != "true" ]] && [[ -z "${CONFIRMED:-}" ]]; then
    if ! confirm_configure; then
        return 2
    fi
    CONFIRMED=1
fi
```

**Fix:** Use file-based lock for the entire configuration operation. Replace the process-global `CONFIRMED` variable with a file-based lock mechanism.

```bash
# Use file-based lock instead of process-global variable
LOCK_FILE="${CONFIG_PATH}.hstslock"
if [[ "$DRY_RUN" != "true" ]] && [[ ! -f "${LOCK_FILE}.locked" ]]; then
    # Acquire lock using mkdir (atomic operation)
    if mkdir "${LOCK_FILE}.lock" 2>/dev/null; then
        trap "rm -rf '${LOCK_FILE}.lock'" EXIT
        if ! confirm_configure; then
            rm -rf "${LOCK_FILE}.lock"
            return 2
        fi
        # Create marker file to indicate confirmation was given
        touch "${LOCK_FILE}.locked"
        rm -rf "${LOCK_FILE}.lock"
    fi
fi
```

**Evidence:** This remains CRITICAL - race condition between checking and setting `CONFIRMED` variable.

---

### ❌ json_escape Function Input Validation (CRITICAL)

**File:** `src/unix/UpdateTomcatHstsUnix.sh:1085-1114`

**Issue:** The `json_escape` function escapes backslashes and quotes, but if `$value` contains a literal backslash followed by a quote sequence, the escaping could be bypassed. No validation that input is a string (could be empty/array).

**Current Code:**
```bash
json_escape() {
    local value="$1"
    if [[ -n "$(which jq 2>/dev/null)" ]]; then
        printf '%s' "$(printf '%s' "$raw" | jq -R -r . 2>/dev/null)" || {
            # Fallback: bash escaping with validation
            raw="${raw//\\/\\\\}"   # backslash first
            raw="${raw//\"/\\\"}"   # double quote
            raw="${raw//$'\t'/\\t}" # tab
            raw="${raw//$'\n'/\\n}" # newline
            raw="${raw//$'\r'/\\r}" # carriage return
            printf '%s' "$raw"
        }
    else
        # Bash escaping with validation (or empty input)
        if [[ -z "$raw" ]]; then
            printf '%s' ""
        else
            raw="${raw//\\/\\\\}"   # backslash first
            raw="${raw//\"/\\\"}"   # double quote
            raw="${raw//$'\t'/\\t}" # tab
            raw="${raw//$'\n'/\\n}" # newline
            raw="${raw//$'\r'/\\r}" # carriage return
            printf '%s' "$raw"
        fi
    fi
}
```

**Fix:** Use `jq -R .` for proper JSON string encoding when available, or add input validation to ensure non-empty string input:

```bash
json_escape() {
    local value="$1"
    # Validate input is a non-empty string
    [[ -n "$value" ]] || return 1
    
    if [[ -n "$(which jq 2>/dev/null)" ]]; then
        printf '%s' "$(printf '%s' "$value" | jq -R . 2>/dev/null)" || {
            # Fallback: bash escaping with validation
            raw="${raw//\\/\\\\}"   # backslash first
            raw="${raw//\"/\\\"}"   # double quote
            raw="${raw//$'\t'/\\t}" # tab
            raw="${raw//$'\n'/\\n}" # newline
            raw="${raw//$'\r'/\\r}" # carriage return
            printf '%s' "$raw"
        }
    else
        # Bash escaping with validation
        if [[ -z "$raw" ]]; then
            printf '%s' ""
        else
            raw="${raw//\\/\\\\}"   # backslash first
            raw="${raw//\"/\\\"}"   # double quote
            raw="${raw//$'\t'/\\t}" # tab
            raw="${raw//$'\n'/\\n}" # newline
            raw="${raw//$'\r'/\\r}" # carriage return
            printf '%s' "$raw"
        fi
    fi
}
```

**Evidence:** CRITICAL - escaping could be bypassed with crafted input containing backslash-quote sequences.

---

### ❌ WinRM Cleartext Risk in Remote PowerShell Scripts (CRITICAL)

**File:** `src/windows/Remote_UpdateTomcatHstsWin.ps1:114-116`

**Issue:** `Invoke-Command` uses default WinRM settings without SSL enforcement. If WinRM HTTP listener exists, credentials and command output travel in cleartext.

**Current Code:** Need to check and add `UseSSL=$true` to `Invoke-Command` calls.

**Fix:** Add `UseSSL=$true` to all `Invoke-Command` calls, and document the requirement for WinRM HTTPS listener. Add early failure if WinRM HTTPS is not configured.

```powershell
# Example fix for Invoke-Command call
Invoke-Command -ComputerName $targetComputer -ScriptBlock { ... } -UseSSL $true

# Or with conditional check
if (-not (Test-WsMan | Select-Object -ExpandProperty EnablePowerShellRemoting)) {
    Write-Error "WinRM HTTPS/HTTP not configured. Cannot proceed with remote execution."
    exit 1
}
```

**Evidence:** CODE_REVIEW_REPORT_20261211.md Item 3: "CRITICAL - WinRM cleartext risk (NOT ADDRESSED - Remote scripts need UseSSL)" - partially fixed in Remote scripts but main scripts may still lack it.

---

## Security Issues (HIGH)

### ❌ Incomplete Path Validation for --report-file and --log-file Parameters (HIGH)

**File:** `src/unix/UpdateTomcatHstsUnix.sh`

**Issue:** While `validate_file_path()` blocks `..` and null bytes, **validation for `--report-file` and `--log-file` paths is missing** before use. Parameters accept any string without comprehensive validation.

**Fix:** Add path validation for `--report-file` and `--log-file` parameters similar to `validate_file_path()`, and validate paths before use.

```bash
# Add validation after parsing arguments
if [[ -n "$REPORT_FILE" ]]; then
    validate_file_path "$REPORT_FILE" "report-file" || {
        log_error "Invalid report-file path: $REPORT_FILE"
        exit 2
    }
fi

if [[ -n "$LOG_FILE" ]]; then
    validate_file_path "$LOG_FILE" "log-file" || {
        log_error "Invalid log-file path: $LOG_FILE"
        exit 2
    }
fi
```

**Evidence:** CODE_REVIEW_REPORT_20261211.md Item 2: "Still missing: validation for `--report-file` and `--log-file` paths before use."

---

### ❌ Monolithic main() Function (HIGH)

**File:** `src/unix/UpdateTomcatHstsUnix.sh` (~2152 lines)

**Issue:** `main()` function remains large and complex. While `audit_hsts_headers()` was split, `main()` and `configure_hsts_headers()` remain monolithic.

**Fix:** Continue refactoring `main()` into smaller focused functions. Extract:
- `parse_arguments()` - argument parsing and validation
- `run_audit()` - audit logic
- `run_configure()` - configuration logic  
- `generate_report()` - report generation

**Evidence:** CODE_REVIEW_REPORT_20261211.md Item 4: "main() still ~420 lines (still long)"

---

### ❌ Atomic Write Cross-Volume Issue (HIGH)

**File:** `src/unix/UpdateTomcatHstsUnix.sh` and Windows PowerShell scripts

**Issue:** Temp files created in default `/tmp` which could be on different volumes than target files. However, line 960 already uses `mktemp "${config_path}.XXXXXX"` which creates temp file in same directory.

**Fix:** Verify all temp file creation uses same-directory approach. The `mktemp "${config_path}.XXXXXX"` pattern at line 960 is correct. Ensure other mktemp calls also use same-directory approach or `--tmpdir` specification.

**Evidence:** CODE_REVIEW_REPORT_20261211.md Item 5: "NOT ADDRESSED - fix temp file location" - PARTIALLY RESOLVED: line 960 already uses same-directory mktemp.

---

### ❌ Deep Nesting in apply_compliant_hsts() (HIGH)

**File:** `src/unix/UpdateTomcatHstsUnix.sh:790-939`

**Issue:** Some sections still have 5+ levels of nesting in nested `if/else` chains, particularly the Perl/AWK decision logic.

**Fix:** Use guard clauses, early returns, or extract logic into helper functions. The `apply_hsts_filter()` helper (lines 705-724) was extracted but nesting remains in other sections.

**Evidence:** CODE_REVIEW_REPORT_20261211.md Item 5: "some sections (lines 790-939) still have 5+ levels of nesting"

---

### ❌ Error Handling Inconsistency (HIGH)

**File:** Throughout scripts

**Issue:** Mixed error handling patterns:
- `audit_hsts_headers "$config_content" || true` - error suppressed
- `if ! configure_hsts_headers "$config_content" "$web_xml_path"; then` - error checked
- Some functions return 1 without setting proper exit codes
- `main` uses both exit and return

**Fix:** Establish consistent error handling pattern. All functions should return standardized exit codes (0=success, 1=non-compliant, 2=error). Document the pattern and enforce it.

**Evidence:** CODE_REVIEW_REPORT_20261211.md Item 7: "Some functions `return 1` without setting exit codes, `main` uses both exit and return"

---

### ❌ XXE Vulnerability - Missing Protection (HIGH)

**File:** `scripts/hsts_common.sh`, `src/unix/UpdateTomcatHstsUnix.sh`, Windows PowerShell scripts

**Issue:** Scripts use `xmllint` without `--noent` flag or PowerShell `[xml]` type accelerator without entity handling configuration. XXE attacks can read arbitrary files, perform port scanning, cause denial of service.

**Fix:**
- Bash: Use `xmllint --noent --noout` to disable external entity processing
- PowerShell: Configure `[xml]::Load()` with entity expansion disabled

**Evidence:** SECURITY_REVIEW_REPORT.md High Severity Finding #2: "XXE vulnerabilities - Acknowledged: Minor risk; scripts parse controlled XML files, not user-supplied input"

---

### ❌ Security Level Magic Numbers (HIGH)

**File:** `src/windows/UpdateTomcatHstsWin.ps1:96-141` and Remote scripts

**Issue:** Four hardcoded security level switches (basic/high/veryhigh/maximum) with magic numbers (`31536000`, `63072000`) duplicated in Remote scripts. No validation that `MAX_AGE_2_YEARS=63072000` is within acceptable bounds.

**Fix:** Define constants at top of module: `$SEC_IN_1_YEAR = 31536000; $SEC_IN_2_YEARS = 63072000`. Centralize in `hsts_iis_common.ps1`.

**Evidence:** CODE_REVIEW_REPORT_20261211.md Item 8: "Four hardcoded security level switches with magic numbers duplicated in Remote scripts"

---

### ❌ Missing ValidateSet on Path Parameters (MEDIUM)

**File:** Windows PowerShell scripts parameter definitions

**Issue:** Parameters accept any string without validation. Could accept `..\`, null bytes, or invalid paths.

**Fix:** Add attribute: `[ValidateScript({ $null -ne $_ -and $_ -notmatch '\.\.') }]` or use `Test-ValidFilePath` function.

**Evidence:** CODE_REVIEW_REPORT_20261211.md: "Parameters accept any string without validation"

---

## Code Quality Issues

### ❌ Unused/Redundant Variables (LOW)

**File:** `src/unix/UpdateTomcatHstsUnix.sh`

**Issue:** 
- `RESULTS_JSON` (line 55) is declared but never used in visible code
- `RECOMMENDED_HSTS` and `RECOMMENDED_HSTS_FULL` are defined twice (lines 44-45 and 2088-2091)

**Fix:** Remove unused variables and consolidate duplicate definitions.

---

### ❌ Global State Management Issues (MEDIUM)

**File:** Throughout scripts

**Issue:** Many global variables (`COMPLIANCE_TABLE_ROWS`, `COMPLIANT_COUNT`, `NON_COMPLIANT_COUNT`, `CONFIRMED`, `NON_INTERACTIVE`) are modified by multiple functions, making it difficult to track state, test individual functions, or understand full state at any point.

**Fix:** Pass state as function parameters or use a structured approach (e.g., associative arrays passed by reference).

---

### ❌ set -u (nounset) Risks (MEDIUM)

**File:** Throughout scripts using `set -euo pipefail`

**Issue:** Several potential unbound variable issues. The `:-` default at line 212 suggests developers were aware of the risk, but there may be other instances.

**Fix:** Audit all variable references and ensure proper defaulting with `:-` or `${var-default}` patterns.

---

### ❌ Symlink Handling Warnings but No Prevention (MEDIUM)

**File:** `src/unix/UpdateTomcatHstsUnix.sh:240-243`

**Issue:** Warn about symlinks but continue processing, which could be a security risk if an attacker can swap symlinks between invocations.

**Fix:** Either reject symlink paths or add additional validation (e.g., verify the target file hasn't changed since last check).

---

### ❌ Missing Tests for Core Functions (HIGH)

**File:** `tests/unix/`

**Issue:** No test files exist for core script functions. Critical functions like `is_compliant_header()`, `find_all_hsts_headers()`, and `audit_hsts_headers()` have no test coverage.

**Fix:** Create unit tests covering:
- Various HSTS header formats
- Edge cases (empty headers, malformed XML, missing directives)
- Different security levels
- The `confirm_configure` function with various user responses

**Evidence:** CODE_REVIEW_REPORT_20261211.md Item 8: "Core functions `detect_hsts_headers()`, `audit_hsts_headers()`, `apply_compliant_hsts()` lack dedicated unit test functions"

---

### ❌ Lack of Documentation for Complex Logic (MEDIUM)

**File:** `src/unix/UpdateTomcatHstsUnix.sh` - `find_all_hsts_headers()` function

**Issue:** Complex filtering logic is not well-documented. The line-number tracking and the distinction between filter-based and direct headers is unclear.

**Fix:** Add detailed comments explaining the parsing logic, especially the line-number tracking and the distinction between filter-based and direct headers.

---

## Summary of Recommendations

### Immediate Fixes (Must Fix Before Production):

1. **Fix race condition** in confirmation bypass logic for concurrent executions - FILE-BASED LOCK
2. **Add proper input validation** for all parameters (--report-file, --log-file, paths)
3. **Fix json_escape** to use jq or validate input
4. **Add WinRM SSL enforcement** in Remote PowerShell scripts
5. **Ensure atomic writes** use same-directory temp files (already partially fixed at line 960)

### High Priority:

6. **Refactor monolithic functions** - Split `main()` and `configure_hsts_headers()` into smaller pieces
7. **Reduce nesting depth** using guard clauses and helper functions in `apply_compliant_hsts()`
8. **Standardize error handling** across all functions
9. **Add XXE protection** - `xmllint --noent` for bash, PowerShell entity handling
10. **Centralize security level constants** in both Unix and Windows scripts

### Medium Priority:

11. **Add input validation** with `ValidateSet`/`ValidateScript` on all path parameters
12. **Improve error messages** to be more actionable (remove sensitive paths)
13. **Add unit tests** for core functions
14. **Fix symlink handling** to prevent TOCTOU attacks
15. **Add null byte validation** where missing (validate_file_path)

### Lower Priority:

16. **Add documentation** for complex parsing logic
17. **Centralize all magic numbers** and strings
18. **Improve code formatting** and line length
19. **Add optional JSON schema validation** for output
20. **Enhance comments** for complex logic sections

---

## Final Grade: B-

The scripts have made significant progress addressing the initial 2026-12-10 review findings. Many HIGH severity items have been resolved, including the NON_INTERACTIVE bypass bug, code structure improvements, and the atomic write fix. However, several CRITICAL security issues remain:

1. **Race condition** in confirmation bypass logic for concurrent executions
2. **WinRM SSL enforcement** missing in main Remote PowerShell scripts
3. **Input validation gaps** for log file, report file, and temp file paths
4. **Error handling inconsistency** across functions

These must be fixed before production release. A follow-up code review is recommended after these changes.