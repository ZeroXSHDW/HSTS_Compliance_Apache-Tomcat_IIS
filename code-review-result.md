# Code Review: UpdateTomcatHstsUnix.sh and Associated Scripts

**File:** `src/unix/UpdateTomcatHstsUnix.sh`, `src/windows/UpdateTomcatHstsWin.ps1`, `src/windows/UpdateIisHstsWin.ps1`

**Total Lines (Unix):** ~2339

**Review Date:** 2026-12-10

**Reviewer:** Code Reviewer Agent

---

## Executive Summary

This repository provides HSTS (HTTP Strict Transport Security) configuration audit and remediation for Apache Tomcat (and IIS on Windows). The scripts implement OWASP HSTS Cheat Sheet recommendations and support both audit (read-only) and configure (remediation) modes.

**Overall Assessment:** The scripts are functional and well-structured for their intended purpose, but have several areas that need improvement for production use, particularly around error handling, input validation, and code maintainability. The Unix shell script has a critical bug with the `NON_INTERACTIVE` environment variable bypass, and both scripts need better consistency in confirmation/prompt handling.

---

## Security Issues (CRITICAL)

### ❌ `NON_INTERACTIVE` Environment Variable Bypass (CRITICAL)

The test suite confirms a bug where `NON_INTERACTIVE=true` does not properly bypass confirmation in configure mode.

**Issue:** When `NON_INTERACTIVE=true` is set and the script runs in `--mode configure` (without `--dry-run`), the script fails with exit code 1 instead of succeeding.

**Root Cause:** The `CONFIRMED` variable is checked at line 1721 BEFORE `confirm_configure` is called, and the `CONFIRMED=1` set inside `confirm_configure` (line 1725) doesn't prevent re-entry of the confirmation block for subsequent files because `confirm_configure` returns 0 early without setting `CONFIRMED` in all code paths.

**Evidence:** Test `Non_Interactive_Bypass` fails: "configure with NON_INTERACTIVE=true failed (exit=1)"

**Fix:** Move the `NON_INTERACTIVE` check to line 1721, OR ensure `CONFIRMED` is set before the check, OR restructure the logic to check `NON_INTERACTIVE` before the `CONFIRMED` check.

```bash
# Current (line 1721):
if [[ "$DRY_RUN" != "true" ]] && [[ -z "${CONFIRMED:-}" ]]; then

# Fixed - check NON_INTERACTIVE first:
if [[ "$DRY_RUN" != "true" ]] && [[ "${NONTERACTIVE:-}" != "true" ]] && [[ -z "${CONFIRMED:-}" ]]; then
```

### ❌ Missing Input Validation for Critical Parameters (HIGH)

The script accepts `--mode configure` which modifies system files without adequate validation:

- No validation that file paths exist and are accessible
- No validation that security level values are valid
- No validation that Tomcat directories are actually Tomcat configuration directories

**Recommendation:** Add proper input validation early in the script, similar to the PowerShell scripts which use `[ValidateSet]` attributes.

### ❌ No Validation of Temp File Operations (HIGH)

Multiple `mktemp` calls without proper error handling throughout the script. While some error handling exists (lines 43-47), the script continues execution in some paths even when temp file creation fails.

**Recommendation:** Add proper error handling that exits the script when temp file creation fails, or use `mktemp -t` with a unique prefix and validate the result.

### ❌ Command Injection Risk in `json_escape` (MEDIUM)

The `json_escape` function (lines 55-63) appears safe but is used extensively in JSON report generation. If any variable contains malicious content that bypasses earlier validation, it could inject JSON.

**Recommendation:** Add input sanitization before calling `json_escape`, or use a more robust JSON generation approach (e.g., `jq`).

---

## Code Quality (HIGH)

### ❌ Functions Too Long (HIGH)

Several functions exceed the 50-line limit, making the code hard to maintain and test:

- `audit_hsts_headers()` - ~280 lines (lines 414-695)
- `apply_compliant_hsts()` - ~150 lines (lines 790-939)
- `configure_hsts_headers()` - ~50 lines (lines 1033-1283)
- `main()` - ~380 lines (lines 1955-2335)

**Recommendation:** Break these into smaller, focused functions. The `audit_hsts_headers` function should be split into:
- Header detection
- Compliance checking  
- Result reporting

### ❌ Deep Nesting (> 4 levels) (HIGH)

Multiple sections have nesting deeper than 4 levels, particularly in `apply_compliant_hsts` (lines 810-923). The Perl/AWK decision logic creates 5+ levels of nesting.

**Recommendation:** Use guard clauses, early returns, or extract logic into helper functions to reduce nesting depth.

### ❌ Repeated Code Patterns (HIGH)

The Perl/AWK decision pattern is repeated at least 3-4 times in the script (lines 861-872, etc.). Each repetition is an opportunity for bugs to be introduced inconsistently.

**Recommendation:** Extract the Perl/AWK decision logic into a helper function:

```bash
apply_hsts_filter() {
    local content="$1"
    local output_file="$2"
    local temp_filter="$3"
    
    if command -v perl > /dev/null 2>&1; then
        perl -pe "s|</web-app>|$(cat "$temp_filter")\n</web-app>|" <<< "$content" > "$output_file"
    else
        # Manual fallback
        ...
    fi
}
```

### ❌ Magic Numbers and Strings (MEDIUM)

- `MIN_MAX_AGE=31536000` (1 year in seconds) - defined at line 50, used throughout
- Security level values: `basic`, `high`, `veryhigh`, `maximum`
- Various threshold values scattered throughout

**Recommendation:** Centralize all constants at the top with clear documentation and named references.

### ❌ Unused/Redundant Variables (LOW)

- `RESULTS_JSON` (line 55) is declared but never used in the visible code
- `RECOMMENDED_HSTS` and `RECOMMENDED_HSTS_FULL` are defined twice (lines 44-45 and 2088-2091)

**Recommendation:** Remove unused variables and consolidate duplicate definitions.

### ❌ Inconsistent Error Handling (HIGH)

Mixed error handling patterns:
- `audit_hsts_headers "$config_content" || true` - error suppressed (line 1875)
- `if ! configure_hsts_headers "$config_content" "$web_xml_path"; then` - error checked (line 1937)

**Recommendation:** Establish a consistent error handling pattern and document it. Consider using a result/error variable that all functions return.

### ❌ Global State Management Issues (MEDIUM)

The script uses many global variables (`COMPLIANCE_TABLE_ROWS`, `COMPLIANT_COUNT`, `NON_COMPLIANT_COUNT`, `CONFIRMED`, `NON_INTERACTIVE`) that are modified by multiple functions. This makes it difficult to:
- Track state across function calls
- Test individual functions in isolation
- Understand the full state of the script at any point

**Recommendation:** Pass state as function parameters or use a structured approach (e.g., associative arrays passed by reference).

### ❌ `set -u` (nounset) Risks (MEDIUM)

The script uses `set -euo pipefail` but has several potential unbound variable issues. The `:-` default at line 212 suggests developers were aware of the risk, but there may be other instances.

**Recommendation:** Audit all variable references and ensure proper defaulting with `:-` or `${var-default}` patterns.

### ❌ Symlink Handling Warnings but No Prevention (MEDIUM)

Lines 240-243: Warn about symlinks but continue processing, which could be a security risk if an attacker can swap symlinks between invocations.

**Recommendation:** Either reject symlink paths or add additional validation (e.g., verify the target file hasn't changed since last check).

---

## Best Practices (MEDIUM)

### ❌ Missing Tests (HIGH)

No test files exist for the core script functions. Critical functions like `is_compliant_header()`, `find_all_hsts_headers()`, and `audit_hsts_headers()` have no test coverage.

**Recommendation:** Create unit tests covering:
- Various HSTS header formats
- Edge cases (empty headers, malformed XML, missing directives)
- Different security levels
- The `confirm_configure` function with various user responses

### ❌ Lack of Documentation for Complex Logic

The `find_all_hsts_headers()` function has complex filtering logic that's not well-documented. The line-number tracking and the distinction between filter-based and direct headers is unclear.

**Recommendation:** Add detailed comments explaining the parsing logic, especially the line-number tracking and the distinction between filter-based and direct headers.

### ❌ Lack of Documentation for Complex Logic

The `find_all_hsts_headers()` function has complex filtering logic that's not well-documented. The line-number tracking and the distinction between filter-based and direct headers is unclear.

**Recommendation:** Add detailed comments explaining the parsing logic, especially the line-number tracking and the distinction between filter-based and direct headers.

### ❌ `set -u` (nounset) Risks

The script uses `set -euo pipefail` but has several potential unbound variable issues. The `:-` default at line 212 suggests the developers were aware of the risk, but there may be other instances.

**Recommendation:** Audit all variable references and ensure proper defaulting.

---

## Specific Issues Found

### 1. **Safety Concern: Confirmation Bypass** (CRITICAL)

The `confirm_configure` function always returns 0, and `CONFIRMED` is set after the first file, meaning subsequent files skip confirmation entirely. When `NON_INTERACTIVE=true` is set, the script fails because the confirmation logic doesn't properly account for the environment variable.

**Fix:** Either:
- Make `confirm_configure` actually prompt the user in interactive mode
- Or restructure the logic to properly check `NON_INTERACTIVE` before the `CONFIRMED` check

### 2. **Atomic File Write Race Condition** (HIGH)

The script uses `mv` for atomic file replacement (line 1218), which is good. However, the temporary file `${config_path}.tmp.$$` could be intercepted if the script runs with elevated privileges and the `$$` PID predictor is known.

**Fix:** Use `mktemp` with a directory in the same filesystem, or add a short random suffix.

### 3. **XML Generation Could Produce Invalid Output** (HIGH)

The `apply_compliant_hsts` function generates XML filter blocks with hardcoded structure (lines 824-849). If the existing web.xml has a different structure (e.g., namespaces, different element ordering), the generated XML may be invalid.

**Fix:** Parse the existing XML structure and insert the filter block programmatically, or validate the generated output more thoroughly.

### 4. **Missing File Extension Validation** (MEDIUM)

The `validate_file_path` function checks for `..` in paths but doesn't validate that the resulting file has the expected extension (`.xml` for web.xml, context.xml, etc.).

**Fix:** Add extension validation when appropriate.

### 5. **Error Messages Could Be More Actionable** (MEDIUM)

Many error messages are generic (line 260): `log_error "Configuration file not found: $config_path"`

**Fix:** Include suggested troubleshooting steps, e.g.: `"Configuration file not found: $config_path. Verify the path is correct and you have read permissions."`

---

## Summary of Recommendations

### Immediate Fixes (Critical Security):

1. **Fix `NON_INTERACTIVE` handling** - Properly bypass confirmation when `NON_INTERACTIVE=true` is set
2. **Add proper input validation** for all file paths and parameters
3. **Ensure temp file operations check return values** and fail gracefully

### High Priority:

4. **Refactor long functions** - Split `audit_hsts_headers`, `apply_compliant_hsts`, and `main` into smaller pieces
5. **Reduce nesting depth** using guard clauses and helper functions
6. **Eliminate code duplication** in Perl/AWK fallback patterns
7. **Add unit tests** for core functions

### Medium Priority:

8. **Centralize constants** and magic numbers
9. **Improve error messages** to be more actionable
10. **Add proper documentation** for complex parsing logic
11. **Fix `set -u` compliance** throughout the script

### Lower Priority:

12. **Improve code formatting** and line length
13. **Enhance comments** for complex logic sections
14. **Add optional JSON schema validation** for output

---

## Conclusion

The scripts successfully implement their intended purpose of auditing and configuring HSTS for Apache Tomcat. The OWASP compliance logic is correctly implemented, and the audit/output formatting is well-done. However, several code quality and security issues need to be addressed before this script should be used in production environments.

**Final Grade:** B- (functional but needs refactoring for production use)

---
*This review was generated following ECC code-reviewer guidelines. All severity classifications follow the ECC check categories.*