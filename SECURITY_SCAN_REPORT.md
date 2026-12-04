# Security Scan Report - HSTS_Compliance_Apache-Tomcat_IIS

## Overview
This security scan analyzed the HSTS Compliance Apache Tomcat IIS project for potential security vulnerabilities, code quality issues, and unsafe practices.

**Scan Date:** 2026-12-04
**Scope:** All source files in `src/unix/`, `src/windows/`, and related directories

---

## 1. CRITICAL FINDINGS

### ⚠️ No Critical Security Vulnerabilities Found
- No code injection vulnerabilities (`eval`, `exec`, `system()`) detected in shell scripts
- No dangerous PowerShell cmdlets (`Invoke-Expression`) detected
- No hardcoded secrets, passwords, or API keys found
- No obvious backdoors or malicious code patterns

---

## 2. MEDIUM FINDINGS

### 2.1 Shell Script: `UpdateTomcatHstsUnix.sh`

| Issue | Severity | Location | Description |
|-------|----------|----------|-------------|
| **File write operations** | Medium | Lines 807, 862, 875, 894, 905-906, 919, 1195-1205, 1218, 1226, 1232, 1240, 1250, 1266 | Script writes/overwrites `web.xml` configuration files. While it includes backup and rollback mechanisms, improper execution could overwrite critical server config. |
| **`rm -f` commands** | Medium | Lines 74, 807, 857, 1060, 1085, 1093, 1114, 1160, 1226 | Multiple `rm -f` calls for temp file cleanup. With `set -euo pipefail`, failed deletions could cause unexpected exits. |
| **`chmod`/`chown` operations** | Medium | Lines 1197-1205, 1212 | Permissions and ownership restoration - if running as wrong user, could leave files with incorrect permissions. |
| **`perl` execution** | Medium | Lines 721-742 | Uses Perl for XML block removal. Perl execution is generally safe but could be vulnerable to path injection if temp file paths are user-controlled. |
| **`mv` atomic move** | Medium | Line 1218 | Atomic file replacement - if source and target are on different filesystems, fallback behavior may not be atomic. |
| **`ps aux` process scanning** | Low | Line 981 | Checks for running Tomcat - information disclosure risk minimal, but could reveal server state. |
| **`getenforce` SELinux check** | Low | Line 987 | SELinux status check - minimal risk. |

### 2.2 PowerShell Script: `UpdateTomcatHstsWin.ps1`

| Issue | Severity | Location | Description |
|-------|----------|----------|-------------|
| **`Invoke-Expression` not used** | N/A | N/A | No `Invoke-Expression` found - good practice avoided. |
| **`Remove-Item` operations** | Medium | Lines 1491, 1727 | Removes temp files. Could accidentally delete important files if paths are misconfigured. |
| **Registry access** | Medium | Lines 652-684 | Reads Windows Registry for Tomcat installations. Registry access could expose installation paths. |
| **WMI process queries** | Low | Lines 687-718 | Queries WMI for Java processes. Could expose running processes on target system. |
| **Service enumeration** | Low | Lines 721-748 | Enumerates Windows services. Minimal risk, information disclosure only. |
| **Network drive scanning** | Low | Lines 589-626 | Scans mapped network drives. Could expose network topology. |

### 2.3 PowerShell Script: `UpdateIisHstsWin.ps1`

| Issue | Severity | Location | Description |
|-------|----------|----------|-------------|
| **No major security issues** | N/A | N/A | Script structure is clean with proper admin right checks. |
| **`Remove-Item` operations** | Medium | Throughout | Standard PowerShell file operations with `-Force` flag. |
| **Credential parameter** | Low | Line 31 | Accepts optional `PSCredential` for remote connections - must be handled carefully to avoid credential leakage. |

---

## 3. SECURITY BEST PRACTICES ASSESSED

### ✅ Positive Security Controls

1. **Default audit mode** - Scripts default to `audit` mode (read-only), requiring explicit `--mode configure` for modifications
2. **`--dry-run` flag** - Strongly recommended before applying changes; preview mode never writes to actual config files
3. **Backup creation** - `backup_config()` function creates timestamped backups before any modifications
4. **Atomic file operations** - Unix script uses `mv` for atomic file replacement; PowerShell uses `Remove-Item` + `Write-Content` pattern
5. **Error handling** - `set -euo pipefail` in bash; `ErrorActionPreference = "Stop"` in PowerShell
6. **Cleanup traps** - `trap cleanup_temp_files EXIT ERR INT TERM` in bash script ensures temp file cleanup on exit
7. **Permission preservation** - Both scripts attempt to preserve original file permissions, ownership, and SELinux context
8. **XML validation** - Post-write XML validation with automatic rollback on failure
9. **Least privilege enforcement** - PowerShell checks admin rights and warns if running without privileges
10. **No cloud telemetry** - Project follows "no-cloud, no-telemetry" posture per SECURITY.md

### ⚠️ Areas for Improvement

1. **Path traversal protection** - `validate_file_path()` in bash warns about `..` in paths but still allows relative paths (line 235-237)
2. **Symlink warnings** - Detected and warned about but still allows symlinks (line 240-243)
3. **Null byte check** - Commented out in `validate_file_path()` (lines 228-232)
4. **Windows UNC path handling** - PowerShell network drive scanning could potentially access sensitive network locations
5. **Registry access without access controls** - PowerShell reads registry keys without additional permission checks beyond what Windows provides

---

## 4. RECOMMENDATIONS

### Recommended Actions:

1. **Enable null byte path validation** - Uncomment the null byte check in `validate_file_path()` function (bash, line 228-232)
2. **Add path canonicalization** - Resolve symlinks and canonicalize paths before operations
3. **Add `--confirm` flag** - Additional confirmation step before actual configuration changes
4. **Enhance logging** - Add more detailed audit logs of what configurations were changed and when
5. **Add integrity checks** - Consider adding checksum verification of modified files
6. **Restrict script execution** - Consider adding shebang enforcement and permission checks (`chmod 750`)
7. **Add network drive access controls** - For PowerShell scripts, consider restricting network drive scanning
8. **Document security posture** - The existing SECURITY.md is good; consider adding this scan report

### Code Quality Improvements:

1. **Add unit tests** for the audit functions with known good/bad configurations
2. **Add integration tests** with actual Tomcat/web.xml files
3. **Add CI/CD pipeline** security scanning (dependency checks, secret scanning)
4. **Consider adding signature verification** for downloaded/updated scripts

---

## 5. OVERALL ASSESSMENT

**Risk Level:** LOW

The HSTS Compliance Apache Tomcat IIS project demonstrates good security practices:

- ✅ Defaults to safe audit mode
- ✅ Preview/dry-run mode available
- ✅ Backup and rollback mechanisms
- ✅ Proper error handling and validation
- ✅ No critical vulnerabilities detected
- ✅ Follows local-first, no-cloud posture
- ✅ MIT licensed with clear security reporting path

**Suggested Next Steps:**
1. Run the scripts in audit mode first to verify they correctly identify HSTS configuration
2. Use `--dry-run` before `--mode configure`
3. Keep backups of existing web.xml files before running configure mode
4. Review and validate the generated reports