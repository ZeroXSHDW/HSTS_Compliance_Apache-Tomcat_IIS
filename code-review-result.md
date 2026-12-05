# Code Review: UpdateTomcatHstsUnix.sh

**File:** `src/unix/UpdateTomcatHstsUnix.sh`
**Total Lines:** ~2339
**Review Date:** 2026-12-05
**Reviewer:** Code Reviewer Agent

---

## Executive Summary

This script provides HSTS (HTTP Strict Transport Security) configuration audit and remediation for Apache Tomcat. It implements OWASP HSTS Cheat Sheet recommendations and supports both audit (read-only) and configure (remediation) modes.

**Overall Assessment:** The script is functional and well-structured for its purpose, but has several areas that need improvement for production use, particularly around error handling, input validation, and code maintainability.

---

## Security Issues (CRITICAL)

### ❌ Missing Input Validation for Critical Parameters

The script accepts `--mode configure` which modifies system files without adequate validation:

```bash
# Line 1912-1916: Confirmation is skipped after first file
if [[ "$DRY_RUN" != "true" ]] && [[ -z "${CONFIRMED:-}" ]]; then
    if ! confirm_configure; then
        return 2
    fi
    CONFIRMED=1
fi
```

**Issue:** The `confirm_configure` function always returns 0 (non-interactive mode), meaning there's NO actual confirmation when running in configure mode. This is a significant safety issue.

**Recommendation:** Either implement proper interactive confirmation or add a `--non-interactive` flag that explicitly skips confirmation with a clear warning.

### ❌ No Validation of Temp File Operations

Multiple `mktemp` calls without checking return values:

```bash
local temp_file=$(mktemp) || {
    log_error "Failed to create temporary file"
    CONFIGURE_RESULT="Failed to create temporary file"
    return 1
}
```

While some error handling exists, the script continues execution in some paths even when temp file creation fails, which could lead to unpredictable behavior.

### ❌ Potential Command Injection in `json_escape`

```bash
json_escape() {
    local raw="$1"
    raw="${raw//\\/\\\\}"
    raw="${raw//\"/\\\"}"
    raw="${raw//$'\t'/\\t}"
    raw="${raw//$'\n'/\\n}"
    raw="${raw//$'\r'/\\r}"
    printf '%s' "$raw"
}
```

**Issue:** While the function appears safe, it's used extensively in the JSON report generation at the end of `main()`. If any variable contains malicious content that bypasses earlier validation, it could inject JSON.

**Recommendation:** Add input sanitization before calling `json_escape`, or use a more robust JSON generation approach.

### ❌ Broad `set -euo pipefail` with Unhandled Failures

The script uses `set -euo pipefail` at line 30, which will cause the script to exit on any unbound variable or error. However, many commands are wrapped in `|| true` or have conditional logic that might not properly handle failures.

**Example:** Line 1875: `audit_hsts_headers "$config_content" || true` - the `|| true` masks errors that should be investigated.

---

## Code Quality (HIGH)

### ❌ Functions Too Long

Several functions exceed the 50-line limit:

- `audit_hsts_headers()` - ~280 lines (lines 414-695)
- `apply_compliant_hsts()` - ~150 lines (lines 790-939)
- `configure_hsts_headers()` - ~50 lines (lines 1033-1283)
- `main()` - ~380 lines (lines 1955-2335)

**Recommendation:** Break these into smaller, focused functions. The `audit_hsts_headers` function in particular should be split into:
  - Header detection
  - Compliance checking
  - Result reporting

### ❌ Deep Nesting (> 4 levels)

Multiple sections have nesting deeper than 4 levels:

```bash
# Example from apply_compliant_hsts (lines 810-923)
if [[ $is_xml -eq 1 ]]; then
    if [[ "$filename" == "web.xml" ]] || ...; then
        # Insert filter configuration
        if echo "$cleaned_content" | grep -q "</web-app>"; then
            if command -v perl > /dev/null 2>&1; then
                perl -pe "s|</web-app>|..." <<< "$cleaned_content" > "$output_file"
            else
                # Manual fallback
                local before_tag="${cleaned_content%</web-app>*}"
                local after_tag="</web-app>${cleaned_content#*</web-app>}"
                { printf "%s" "$before_tag"; cat "$temp_filter"; printf "\n%s\n" "$after_tag" } > "$output_file"
            fi
        elif echo "$cleaned_content" | grep -q "</Context>"; then
            # Similar pattern...
        else
            # Append to end
        fi
    else
        # server.xml handling
    fi
else
    # Non-XML configuration
fi
```

**Recommendation:** Use guard clauses, early returns, or extract logic into helper functions to reduce nesting.

### ❌ Repeated Code Patterns

The Perl/AWK fallback pattern is repeated multiple times:

```bash
# Pattern seen in apply_compliant_hsts (lines 861-872)
if command -v perl > /dev/null 2>&1; then
    perl -pe "s|</web-app>|$(cat "$temp_filter")\n</web-app>|" <<< "$cleaned_content" > "$output_file"
else
    # Manual fallback that duplicates logic
fi
```

This pattern appears at least 3-4 times in the script. Each repetition is an opportunity for bugs to be introduced inconsistently.

**Recommendation:** Extract the Perl/AWK decision logic into a helper function.

### ❌ Magic Numbers and Strings

- `MIN_MAX_AGE=31536000` (1 year in seconds) - defined at line 50, used throughout
- Security level values: `basic`, `high`, `veryhigh`, `maximum`
- Various threshold values scattered throughout

**Recommendation:** Centralize all constants at the top with clear documentation.

### ❌ Unused/Redundant Variables

- `RESULTS_JSON` (line 55) is declared but never used in the visible code
- `RECOMMENDED_HSTS` and `RECOMMENDED_HSTS_FULL` are defined twice (lines 44-45 and 2088-2091)

### ❌ Inconsistent Error Handling

Some functions return non-zero on error and the caller checks, while others use `|| true` to suppress errors:

```bash
# Line 1875 - error suppressed
audit_hsts_headers "$config_content" || true

# Line 1937 - error checked  
if ! configure_hsts_headers "$config_content" "$web_xml_path"; then
```

**Recommendation:** Establish a consistent error handling pattern and document it.

---

## Best Practices (MEDIUM)

### ❌ Missing Tests

No test files exist for this script. Critical functions like `is_compliant_header()`, `find_all_hsts_headers()`, and `audit_hsts_headers()` have no test coverage.

**Recommendation:** Create unit tests covering:
- Various HSTS header formats
- Edge cases (empty headers, malformed XML, missing directives)
- Different security levels

### ❌ Lack of Documentation for Complex Logic

The `find_all_hsts_headers()` function has complex filtering logic that's not well-documented:

```bash
# Lines 285-353: Complex HSTS header detection
# The function tracks <filter> blocks, checks for HSTS-related param names,
# and distinguishes between filter-based and direct header configurations
```

**Recommendation:** Add detailed comments explaining the parsing logic, especially the line-number tracking and the distinction between filter-based and direct headers.

### ❌ Global State Management Issues

The script uses many global variables (`COMPLIANCE_TABLE_ROWS`, `COMPLIANT_COUNT`, `NON_COMPLIANT_COUNT`, etc.) that are modified by multiple functions. This makes it difficult to:

- Track state across function calls
- Test individual functions in isolation
- Understand the full state of the script at any point

**Recommendation:** Pass state as function parameters or use a structured approach (e.g., associative arrays).

### ❌ `set -u` (nounset) Risks

The script uses `set -euo pipefail` but has several potential unbound variable issues:

```bash
# Line 71: Check for TEMP_FILES existence
if [[ -n "${TEMP_FILES[*]:-}" ]]; then
```

The `:-` default suggests the developers were aware of the `set -u` risk, but there may be other instances.

**Recommendation:** Audit all variable references and ensure proper defaulting.

### ❌ Symlink Handling Warnings but No Prevention

```bash
# Lines 240-243: Warn about symlinks but continue
if [[ -L "$file_path" ]]; then
    local real_path=$(readlink -f "$file_path" 2>/dev/null || echo "$file_path")
    log_message "WARNING: Configuration path is a symlink, resolved to: $real_path"
fi
```

**Issue:** The script warns about symlinks but continues processing, which could be a security risk if an attacker can swap symlinks between invocations.

**Recommendation:** Either reject symlink paths or add additional validation.

---

## Style (LOW)

### ❌ Formatting Inconsistencies

- Mixed indentation styles (2-space vs 4-space)
- Some `if` blocks have spaces around `[[ ]]` while others don't
- Variable naming is generally consistent but some local variables could be more descriptive

### ❌ Comment Quality Varies

- Some functions have excellent JSDoc-style comments (header block)
- Other functions, particularly the Perl/AWK fallback sections, have minimal inline comments

### ❌ Line Length

Some lines exceed reasonable limits, particularly the Perl one-liners:

```perl
# Line 726-732: Complex Perl regex
$content =~ s{<filter>(?:(?!</filter>).)*?(?:HstsHeaderFilter|HttpHeaderSecurityFilter|hstsMaxAgeSeconds|hstsIncludeSubDomains|hstsPreload)(?:(?!</filter>).)*?</filter>\s*}{
```

**Recommendation:** Break long lines for readability.

---

## Specific Issues Found

### 1. **Safety Concern: Confirmation Bypass** (CRITICAL)

The `confirm_configure` function always returns 0, and `CONFIRMED` is set after the first file, meaning subsequent files skip confirmation entirely. This defeats the safety purpose of the `--dry-run` flag's intent.

**Fix:** Either:
- Make `confirm_configure` actually prompt the user in interactive mode
- Or rename `--non-interactive` to explicitly mean "skip confirmation with explicit warning"

### 2. **Atomic File Write Race Condition**

The script uses `mv` for atomic file replacement (line 1218), which is good. However, the temporary file `${config_path}.tmp.$$` could be intercepted if the script runs with elevated privileges and the `$$` PID predictor is known.

**Fix:** Use `mktemp` with a directory in the same filesystem, or add a short random suffix.

### 3. **XML Generation Could Produce Invalid Output**

The `apply_compliant_hsts` function generates XML filter blocks with hardcoded structure (lines 824-849). If the existing web.xml has a different structure (e.g., namespaces, different element ordering), the generated XML may be invalid.

**Fix:** Parse the existing XML structure and insert the filter block programmatically, or validate the generated output more thoroughly.

### 4. **Missing File Extension Validation**

The `validate_file_path` function checks for `..` in paths but doesn't validate that the resulting file has the expected extension (`.xml` for web.xml, context.xml, etc.).

**Fix:** Add extension validation when appropriate.

### 5. **Error Messages Could Be More Actionable**

Many error messages are generic:

```bash
# Line 260
log_error "Configuration file not found: $config_path"
```

**Fix:** Include suggested troubleshooting steps, e.g.:
> "Configuration file not found: $config_path. Verify the path is correct and you have read permissions."

---

## Summary of Recommendations

### Immediate Fixes (Critical Security):

1. **Fix `confirm_configure`** to either actually confirm or clearly warn when skipping
2. **Add proper input validation** for all file paths
3. **Ensure temp file operations check return values**

### High Priority:

4. **Refactor long functions** - split `audit_hsts_headers`, `apply_compliant_hsts`, and `main` into smaller pieces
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

The script successfully implements its intended purpose of auditing and configuring HSTS for Apache Tomcat. The OWASP compliance logic is correctly implemented, and the audit/output formatting is well-done. However, several code quality and security issues need to be addressed before this script should be used in production environments.

**Final Grade:** B- (functional but needs refactoring for production use)

---
*This review was generated following ECC code-reviewer guidelines. All severity classifications follow the ECC check categories.*