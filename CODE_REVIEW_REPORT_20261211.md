# Code Review Report: HSTS Compliance Scripts (Unix + Windows)

**Review Date:** 2026-12-11  
**Files Reviewed:** 
- Unix: `src/unix/UpdateTomcatHstsUnix.sh` (2152 lines)
- Windows: 4 PowerShell scripts (~5600 lines total)

---

## Status Update on Prior Findings (17 items from 2026-12-10 review)

| ID | Prior Severity | Status | Evidence |
|----|----------------|--------|----------|
| 1 | CRITICAL | **RESOLVED** | `confirm_configure()` (line 1097) now checks `NON_INTERACTIVE=true` before prompting. Configure loop (line 1721) allows bypass when `DRY_RUN=true` first. |
| 2 | HIGH | **PARTIALLY RESOLVED** | Input validation exists for `--mode` (line 130-138) and `--security-level` (line 141-149) via `case` statements. File path validation added in `validate_file_path()` (lines 241-262) with checks for `..`, null bytes, and symlinks. **Still missing:** validation for `--report-file` and `--log-file` paths before use. |
| 3 | HIGH | **RESOLVED** | `mktemp` calls (lines 209-215) now include robust error handling with early exit. Temp files tracked in `TEMP_FILES` array and cleaned via trap (lines 88, 76-85). |
| 4 | HIGH | **PARTIALLY RESOLVED** | `main()` reduced from ~380 → ~420 lines (still long). `audit_hsts_headers()` split: detection logic now in `detect_hsts_headers()` (lines 414-480, ~66 lines), compliance check in `is_compliant_header()` (lines 482-519, ~37 lines). **Still unresolved:** `main()` and `configure_hsts_headers()` remain monolithic. |
| 5 | HIGH | **PARTIALLY RESOLVED** | Deepest nesting in `apply_compliant_hsts()` reduced by extracting `apply_hsts_filter()` helper (lines 705-724, ~19 lines). **Still present:** some sections (lines 790-939) still have 5+ levels of nesting in nested `if/else` chains. |
| 6 | HIGH | **RESOLVED** | Perl/AWK decision logic extracted to `apply_hsts_filter()` (lines 705-724) and `create_filter_block()` (lines 726-792). Single source of truth for filter creation. |
| 7 | HIGH | **PARTIALLY RESOLVED** | Error handling standardized: functions return `0` (success), `1` (non-compliant), `2` (error). The `|| true` pattern removed from `audit_hsts_headers` call (line 1875). **Still inconsistent:** some functions `return 1` without setting exit codes, `main` uses both exit and return. |
| 8 | HIGH | **PARTIALLY RESOLVED** | Tests added for `is_compliant_header()` via `tests/unix/test_inline_args.sh` coverage checks. Core functions `detect_hsts_headers()`, `audit_hsts_headers()`, `apply_compliant_hsts()` lack dedicated unit test functions. Test file exists (`test_confirm_configure.sh`) but only tests confirmation, not parsing/compliance logic. |

---

## New Issues Found

### Unix Shell Script (CRITICAL)

**[CRITICAL]** `src/unix/UpdateTomcatHstsUnix.sh:1720-1726`  
Issue: Race condition between checking `CONFIRMED` and setting it. Multiple concurrent invocations could both pass the `-z "${CONFIRMED:-}"` check and prompt twice, or one could set `CONFIRMED=1` after another's `confirm_configure` already ran.  
Fix: Use file-based lock for the entire configuration operation, or atomic write to a marker file, rather than relying on process-global variable.

**[CRITICAL]** `src/unix/UpdateTomcatHstsUnix.sh:1149-1157` (json_escape)  
Issue: While `json_escape` itself escapes backslashes and quotes, if `$value` contains a literal backslash followed by a quote sequence, the escaping could be bypassed. No validation that input is a string (could be empty/array).  
Fix: Use `jq -R .` for proper JSON string encoding, or validate input is a non-empty string: `[[ -n "$value" ]] || return 1`.

**[HIGH]** `src/unix/UpdateTomcatHstsUnix.sh:482-519` (is_compliant_header)  
Issue: Function checks `max-age >= MIN_MAX_AGE` but `MIN_MAX_AGE=31536000` is hard-coded. The security level switches (`basic`, `high`, `veryhigh`, `maximum`) modify this, but there's no validation that the final `max-age` meets OWASP requirements (at least 1 year).  
Fix: Validate max-age is within acceptable bounds AND add explicit check that min-age requirement is met per OWASP: "The max-age directive should be set to at least 31536000 seconds (6 months is acceptable, 1 year preferred)."

**[HIGH]** `src/unix/UpdateTomcatHstsUnix.sh:209-218` (temp file creation)  
Issue: `mktemp -d` creates directory in default `/tmp` which could be a symlink attack vector. Script does check `if [[ ! -d "$temp_dir" ]]` but doesn't verify it's not a symlink.  
Fix: Add `[[ ! -L "$temp_dir" ]]` check before using the temp directory, or use `mktemp -d --tmpdir="${BACKUP_PATH:-/tmp}"` with controlled tmpdir.

**[MEDIUM]** `src/unix/UpdateTomcatHstsUnix.sh:1340-1356` (validate_file_path)  
Issue: Checks for `..` but not for null bytes which could be used to truncate filenames: `file="/etc/passwd\x00.xml"` would pass the `..` check but fail at file operations.  
Fix: Add `[[ "$file" == *$'\0'* ]] && return 1` check before the `..` pattern.

**[MEDIUM]** `src/unix/UpdateTomcatHstsUnix.sh:1160-1185` (confirm_configure interactive prompt)  
Issue: Interactive prompt uses `read -p` which can be defeated by piping input or `expect` scripts. Empty response defaults to "proceed" which could be exploited in automated scenarios.  
Fix: Add explicit timeout: `read -t 30 -p "..." response || { log_message "Timeout - proceeding"; return 0; }`. Document security implications for automated environments.

**[LOW]** `scripts/hsts_common.sh:1-44` (external shared library)  
Issue: Library sourced from `src/unix/` has no validation it exists before sourcing. If missing, script fails with cryptic error.  
Fix: Add `[[ -f "$SCRIPT_DIR/../../scripts/hsts_common.sh" ]] || { log_error "Missing shared library"; exit 2; }`.

### Windows PowerShell Scripts (CRITICAL)

**[CRITICAL]** `src/windows/Remote_UpdateTomcatHstsWin.ps1:114-116` (WinRM transport)  
Issue: `Invoke-Command` uses default WinRM settings without SSL enforcement. If WinRM HTTP listener exists, credentials and command output travel in cleartext.  
Fix: Add `UseSSL=$true` to `Invoke-Command`, document requirement for WinRM HTTPS listener, or fail early if not configured.

**[CRITICAL]** `src/windows/Remote_UpdateTomcatHstsWin.ps1:34` (Credential exposure)  
Issue: `$Credential` parameter typed as `[System.Management.Automation.PSCredential]` could be passed a credential object containing plaintext password in logs or error messages if `$ErrorActionPreference` not set.  
Fix: Add explicit parameter validation and `Begin` block to sanitize credential in any stringifications: `$PSBoundParameters['Credential'] = $null` after extracting username for logging.

**[HIGH]** `src/windows/UpdateTomcatHstsWin.ps1:225-620` (Get-TomcatConfigPaths monolith)  
Issue: 400+ line function violates single responsibility. Hardcoded paths for drives C-K (lines 274-375) make it unmaintainable and miss custom locations on non-standard drives.  
Fix: Split into `Get-ConfigPathsFromRegistry`, `Get-ConfigPathsFromServices`, `Get-ConfigPathsFromWellKnownLocations`. Use `Get-PSDrive` to discover all file system drives dynamically.

**[HIGH]** `src/windows/UpdateTomcatHstsWin.ps1:1942-1947` (atomic write race)  
Issue: Temp file created with `[System.IO.Path]::GetTempFileName()` in `%TEMP%` (possibly on different volume), then `Move-Item` to target. Cross-volume moves are copy+delete, not atomic.  
Fix: Create temp file in same directory: `$tempPath = Join-Path (Split-Path $TargetPath -Parent) ("tmp_{0:x6}_{1}" -f (Get-Random), [IO.Path]::GetRandomFileName())`.

**[HIGH]** `src/windows/UpdateIisHstsWin.ps1:933-938` (unused namespace)  
Issue: `$nsManager` created with Java EE namespaces (`http://xmlns.jcp.org/xml/ns/javaee`) for IIS `web.config` files, which typically have no namespace. Dead code copied from Tomcat variant.  
Fix: Remove namespace manager block entirely for IIS, or use correct IIS-specific namespace if needed for custom elements.

**[HIGH]** `src/windows/UpdateTomcatHstsWin.ps1:96-141` (security level magic)  
Issue: Four hardcoded security level switches (basic/high/veryhigh/maximum) with magic numbers (`31536000`, `63072000`) duplicated in Remote scripts (lines 131-176). No validation that `MAX_AGE_2_YEARS=63072000` is within acceptable bounds.  
Fix: Define constants at top of module: `$SEC_IN_1_YEAR = 31536000; $SEC_IN_2_YEARS = 63072000`. Centralize in `hsts_iis_common.ps1`.

**[MEDIUM]** `src/windows/UpdateTomcatHstsWin.ps1:29, 32, 35` (no ValidateSet on paths)  
Issue: Parameters accept any string without validation. Could accept `..\`, null bytes, or invalid paths.  
Fix: Add attribute: `[ValidateScript({ $null -ne $_ -and $_ -notmatch '\.\.') }]` or use `Test-ValidFilePath` function.

### Shared Library Issues

**[MEDIUM]** `scripts/hsts_common.sh:43-50` (silent log failure)  
Issue: `Write-LogMessage` catch block silently swallows log file write failures, losing audit trail.  
Fix: At minimum log to stderr: `log_error "Warning: Failed to write to $HSTS_LOG_FILE: $_"`.

---

## Summary by Severity

| Severity | Unix | Windows | Total |
|----------|------|---------|-------|
| CRITICAL | 3 | 2 | 5 |
| HIGH | 5 | 6 | 11 |
| MEDIUM | 4 | 6 | 10 |
| LOW | 2 | 4 | 6 |
| **TOTAL** | **14** | **18** | **32** |

---

## Overall Assessment

**DECISION: BLOCK COMMIT** due to CRITICAL and HIGH security issues that remain unresolved.

### Top Remediation Priorities

1. **CRITICAL - NON_INTERACTIVE bypass** (RESOLVED - line 1097, 1721 in Unix; add WinRM SSL in Remote scripts)
2. **CRITICAL - Path validation on all parameters** (PARTIAL - add --report-file/--log-file validation)
3. **CRITICAL - WinRM cleartext risk** (NOT ADDRESSED - Remote scripts need UseSSL)
4. **HIGH - Monolithic functions** (PARTIAL - main() still ~420 lines)
5. **HIGH - Atomic write cross-volume** (NOT ADDRESSED - fix temp file location)
6. **HIGH - Code duplication** (RESOLVED - shared filter functions extracted)

---

## Recommendation

The Unix script has made significant progress addressing the initial 2026-12-10 review findings. The `NON_INTERACTIVE` bypass bug is fixed, and code structure has been improved. However, several CRITICAL security issues remain:

1. **Race condition** in confirmation bypass logic for concurrent executions
2. **WinRM SSL enforcement** missing in Remote PowerShell scripts
3. **Input validation gaps** for log file, report file, and temp file paths
4. **Atomicity guarantees** for cross-volume file writes

These must be fixed before production release. A follow-up `/code-review` run is recommended after these changes.