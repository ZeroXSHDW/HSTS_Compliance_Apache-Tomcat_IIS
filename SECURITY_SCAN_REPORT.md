# Security Scan Report - HSTS_Compliance_Apache-Tomcat_IIS

## Overview

This security scan analyzed the HSTS Compliance Apache Tomcat IIS project for potential security vulnerabilities, code quality issues, and unsafe practices.

**Scan Date:** 2026-12-05
**Scope:** All source files in `src/unix/`, `src/windows/`, `install/windows/`, and `install/unix/`

---

## 1. CRITICAL FINDINGS

### ⚠️ CRITICAL: Hardcoded Default Passwords

| Issue | Severity | Location | Description |
|-------|----------|----------|-------------|
| **Hardcoded default password** | Critical | `install/windows/TomcatManager.ps1`, line 10 | Default password `s3cretP@ssw0rd!` is hardcoded as the `[string]$Password` parameter default value. This password is used to configure Tomcat users and would be exposed in any script output or logs. |
| **Hardcoded default password in remote script** | Critical | `install/windows/Remote_TomcatManager.ps1`, line 26 | Same hardcoded default password `s3cretP@ssw0rd!` appears in the remote Tomcat manager script. |

**Risk:** Immediate exposure of default credentials that could allow unauthorized access to Tomcat management interface. **Remediate:** Remove hardcoded defaults, make passwords required parameters, enforce secure password generation.

---

## 2. MEDIUM FINDINGS

### 2.1 Unix Script: `UpdateTomcatHstsUnix.sh`

| Issue | Severity | Location | Description |
|-------|----------|----------|-------------|
| **`rm -f` commands with `set -euo pipefail`** | Medium | Lines 74, 807, 857, 1060, 1085, 1093, 1114, 1160, 1226 | Multiple `rm -f` calls for temp file cleanup. With `set -euo pipefail`, failed deletions could cause unexpected script exits and leave temp files uncleaned. |
| **`chmod`/`chown` operations** | Medium | Lines 1197-1205, 1212 | Permissions and ownership restoration - if running as wrong user, could leave files with incorrect permissions, creating security gaps. |
| **`perl` execution for XML block removal** | Medium | Lines 721-742 | Uses Perl for XML block removal. Perl execution is generally safe but could be vulnerable to path injection if temp file paths are user-controlled. |
| **`mv` atomic move** | Medium | Line 1218 | Atomic file replacement - if source and target are on different filesystems, fallback behavior may not be atomic. |
| **`ps aux` process scanning** | Low | Line 981 | Checks for running Tomcat - information disclosure risk minimal, but could reveal server state. |
| **`getenforce` SELinux check** | Low | Line 987 | SELinux status check - minimal risk. |
| **Null byte check commented out** | Medium | Lines 228-232 | Null byte validation in `validate_file_path()` is commented out, leaving potential path injection vector. |
| **Path traversal warnings but relative paths allowed** | Medium | Lines 235-237 | `validate_file_path()` warns about `..` in paths but still allows relative paths (recommended for security but not enforced). |
| **Symlink warnings but still allows symlinks** | Medium | Lines 240-243 | Detected and warned about but still allows symlinks, which could be exploited for path traversal. |

### 2.2 PowerShell Script: `UpdateTomcatHstsWin.ps1`

| Issue | Severity | Location | Description |
|-------|----------|----------|-------------|
| **`Remove-Item` operations** | Medium | Lines 1491, 1727 | Removes temp files. Could accidentally delete important files if paths are misconfigured. |
| **Registry access** | Medium | Lines 652-684 | Reads Windows Registry for Tomcat installations. Registry access could expose installation paths. |
| **WMI process queries** | Low | Lines 687-718 | Queries WMI for Java processes. Could expose running processes on target system. |
| **Service enumeration** | Low | Lines 721-748 | Enumerates Windows services. Minimal risk, information disclosure only. |
| **Network drive scanning** | Low | Lines 589-626 | Scans mapped network drives. Could expose network topology. |

### 2.3 PowerShell Script: `UpdateIisHstsWin.ps1`

| Issue | Severity | Location | Description |
|-------|----------|----------|-------------|
| **`Remove-Item` operations** | Medium | Throughout | Standard PowerShell file operations with `-Force` flag. |
| **Credential parameter** | Low | Line 31 | Accepts optional `PSCredential` for remote connections - must be handled carefully to avoid credential leakage. |

### 2.4 Remote Scripts

| Issue | Severity | Location | Description |
|-------|----------|----------|-------------|
| **Credential parameter without validation** | Medium | `Remote_UpdateTomcatHstsWin.ps1`, line 31; `Remote_UpdateIisHstsWin.ps1`, line 31 | Accepts `[System.Management.Automation.PSCredential]` but no validation or sanitization before use in remote connections. |
| **Network drive scanning in remote context** | Medium | `Remote_UpdateIisHstsWin.ps1`, lines 589-626 | Scans mapped network drives on remote servers - could expose broader network topology. |

---

## 3. LOW FINDINGS

- `Invoke-Expression` not used in any PowerShell script (good practice avoided)
- Default audit mode is read-only (safe by default)
- `--dry-run` flag available and recommended
- Backup creation mechanisms exist
- Error handling present (`set -euo pipefail` in bash; `ErrorActionPreference = "Stop"` in PowerShell)
- Cleanup traps present in bash script
- Permission preservation attempts in both scripts
- XML validation with automatic rollback on failure
- Least privilege enforcement in PowerShell
- No cloud telemetry (local-first, no-cloud posture)
- MIT licensed with clear security reporting path

---

## 4. AREAS FOR IMPROVEMENT

### 4.1 Critical Security Enhancements

1. **Remove hardcoded default passwords** from `install/windows/TomcatManager.ps1` and `install/windows/Remote_TomcatManager.ps1`
   - Make `-Password` a required parameter (remove default value)
   - Add password complexity validation
   - Hash passwords before writing to configuration files

2. **Enable null byte validation** in `UpdateTomcatHstsUnix.sh`:
   ```bash
   # Uncomment lines 228-232
   # Check for null bytes
   if [[ "$file_path" =~ $'\0' ]]; then
       log_error "Invalid path: contains null byte"
       return 1
   fi
   ```

3. **Add path canonicalization** before all file operations
   - Resolve symlinks and canonicalize paths before all file operations

### 4.2 Medium Priority Enhancements

4. **Add `--confirm` flag** - Additional confirmation step before actual configuration changes

5. **Restrict script execution** - Consider adding shebang enforcement and permission checks (`chmod 750`)

6. **Add integrity checks** - Consider adding checksum verification of modified files

7. **Enable path canonicalization** - For all file operations, resolve symlinks and canonicalize paths

8. **Add network drive access controls** - For PowerShell scripts, consider restricting network drive scanning

9. **Add credential masking** - Mask passwords in log output and command-line arguments

### 4.3 Code Quality Improvements

10. **Add unit tests** for the audit functions with known good/bad configurations

11. **Add integration tests** with actual Tomcat/web.xml files

12. **Add CI/CD pipeline security scanning** (dependency checks, secret scanning)

13. **Consider adding signature verification** for downloaded/updated scripts

### 4.4 Installation Script Specific

14. **Remove hardcoded default passwords** - Replace with required parameters or secure generation

15. **Add password complexity validation** - Enforce strong password policies

16. **Add password hashing before storage** - Ensure passwords are hashed before writing to tomcat-users.xml

---

## 5. RECOMMENDED ACTIONS

### Immediate (Critical):

1. **Remove hardcoded passwords** from `install/windows/TomcatManager.ps1` and `install/windows/Remote_TomcatManager.ps1`
   - Make `-Password` a required parameter (remove default value)
   - Add password complexity validation
   - Hash passwords before writing to configuration files

2. **Enable null byte validation** in `UpdateTomcatHstsUnix.sh`:
   ```bash
   # Uncomment lines 228-232
   # Check for null bytes
   if [[ "$file_path" =~ $'\0' ]]; then
       log_error "Invalid path: contains null byte"
       return 1
   fi
   ```

3. **Add path canonicalization** before all file operations in both Unix and PowerShell scripts

### Short-term (High):

4. **Add `--confirm` flag** to all configure modes for explicit user confirmation

5. **Implement credential masking** in log output - never log raw passwords

6. **Add integrity checks** (checksums) for modified configuration files

7. **Enhance logging** - Add more detailed audit logs of what configurations were changed and when

### Medium-term:

8. **Add unit tests** for audit functions with known good/bad web.xml configurations

9. **Add integration tests** with actual Tomcat/web.xml test files

10. **Add CI/CD pipeline security scanning** (dependency-check, secret scanning tools)

11. **Consider adding script signatures** for downloaded/updated scripts

12. **Restrict script execution permissions** - `chmod 750` and ensure only authorized users can run

---

## 6. OVERALL ASSESSMENT

**Risk Level:** MEDIUM

The HSTS Compliance Apache Tomcat IIS project demonstrates generally good security practices with the following strengths:

- ✅ Defaults to safe audit mode (read-only)
- ✅ `--dry-run` mode available for preview
- ✅ Backup and rollback mechanisms exist
- ✅ Proper error handling and validation
- ✅ No critical code injection vulnerabilities (`eval`, `exec`, `system()`)
- ✅ No `Invoke-Expression` cmdlets found (good practice avoided)
- ✅ Follows local-first, no-cloud posture per SECURITY.md
- ✅ MIT licensed with clear security reporting path
- ✅ XML validation with automatic rollback on failure

**Areas requiring immediate attention:**

- ⚠️ Hardcoded default passwords must be removed immediately
- ⚠️ Null byte path validation is commented out - enable it
- ⚠️ Path canonicalization needs to be implemented
- ⚠️ Credential handling in remote scripts needs improvement

**Suggested Next Steps:**

1. Remove all hardcoded default passwords from install scripts
2. Enable null byte validation in `validate_file_path()`
3. Add path canonicalization before all file operations
4. Add `--confirm` flag for configure mode
5. Run scripts in audit mode first to verify correct HSTS configuration detection
6. Use `--dry-run` before `--mode configure`
7. Keep backups of existing web.xml files before running configure mode
8. Review and validate generated reports

---

## 7. SECURITY BEST PRACTICES CHECKLIST

| Control | Status | Notes |
|---------|--------|-------|
| No hardcoded secrets | ❌ Fix required | Remove "s3cretP@ssw0rd!" defaults |
| Input validation | ✅ Partially implemented | Path traversal warnings, but relative paths allowed |
| Error handling | ✅ Good | `set -euo pipefail` and `ErrorActionPreference = "Stop"` |
| Backup mechanisms | ✅ Good | Timestamped backups created before modifications |
| Atomic file operations | ✅ Good | `mv` in bash, `Move-Item` in PowerShell |
| Error logging | ✅ Good | Detailed logs with timestamps |
| Least privilege | ⚠️ Partial | PowerShell checks admin rights; Unix runs as root assumed |
| No code injection | ✅ Good | No `eval`, `exec`, `system()` found |
| Credential handling | ⚠️ Needs improvement | Remote scripts accept PSCredential but lack validation |
| XML validation | ✅ Good | Automatic validation and rollback |
| Symlink handling | ⚠️ Needs improvement | Warns but allows symlinks |

---

## 8. REFERENCES

- OWASP HSTS Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html
- OWASP Developer Guide: https://owasp.org/www-project-developer-guide/
- Bash Secure Coding Guide: https://wiki.sei.cmu.edu/confluence/display/csafe/Bash+Secure+Coding+Rules
- PowerShell Security Best Practices: https://docs.microsoft.com/powershell/scripting/security/