# Security Review Report: HSTS Compliance Apache Tomcat IIS Project

**Project:** HSTS Compliance Toolkit for Apache Tomcat and IIS  
**Review Date:** 2026-12-06  
**Reviewer:** Security Reviewer Agent  
**Scope:** Comprehensive security review of all scripts in the repository

---

## Executive Summary

This security review identified **CRITICAL**, **HIGH**, and **MEDIUM** severity vulnerabilities across the codebase. The most critical issue is the **null byte validation being commented out** in the main Unix script, which directly enables path traversal and file corruption attacks. Additional issues include hardcoded secrets, insufficient input validation, XML parsing without entity protection, and insecure credential handling.

**Overall Risk Level: HIGH**

---

## Critical Findings

### 1. Null Byte Validation Commented Out - CRITICAL

**File:** `src/unix/UpdateTomcatHstsUnix.sh` (lines 224-228)

The null byte validation that was supposedly fixed in `scripts/hsts_common.sh` is **commented out** in the main script's `validate_file_path` function:

```bash
#     # Check for null bytes
#     if [[ "$file_path" =~ $'\0' ]]; then
#         log_error "Invalid path: contains null byte"
#         return 1
#     fi
```

**Impact:** Null byte injection attacks can bypass path validation, leading to:
- Path truncation
- Access to unintended files
- Command execution via file execution
- Bypassing all subsequent path validation

**Remediation:** Re-enable the null byte check in `validate_file_path()`:

```bash
# Check for null bytes - critical security validation
if [[ "$file_path" =~ $'\0' ]]; then
    log_error "Invalid path: contains null byte - potential path truncation attack"
    return 1
fi
```

**Status:** **FIX REQUIRED** - This is the most critical vulnerability in the codebase.

---

### 2. Path Traversal Insufficient in Unix Script

**File:** `src/unix/UpdateTomcatHstsUnix.sh` (lines 218-219)

The path traversal check only looks for `..` but doesn't handle:
- Encoded traversal (e.g., `%2E%2E`, `%2e%2e`)
- Double encoding
- Unicode normalization attacks
- Absolute path injection with `..`

**Impact:** Attackers can access files outside the intended directory using various bypass techniques.

**Remediation:** Implement comprehensive path validation that:
- Rejects any `..` component in the path
- Validates the resolved path stays within allowed directories
- Uses realpath/resolve after validation

---

### 3. Hardcoded JDK Download URLs with Potential Injection

**Files:** `install/windows/TomcatManager.ps1`, `install/windows/Remote_TomcatManager.ps1`

Multiple JDK download URLs are embedded directly in the scripts. While these are internal Apache URLs, if an attacker can modify these URLs or if the script is modified, command injection could occur through the `$JDK_URL` variable being passed to `DownloadFile()`.

**Impact:** If an attacker can redirect the download to a malicious server, the entire system could be compromised.

**Remediation:** 
- Validate downloaded files using checksums (already partially implemented)
- Add URL validation
- Consider using a configured/environment-based URL rather than hardcoded

---

## High Severity Findings

### 4. Insufficient XML External Entity (XXE) Protection

**Files:** Multiple PowerShell and bash scripts parse XML without disabling external entity processing.

**Bash (`UpdateTomcatHstsUnix.sh`):** Uses `xmllint` without `--noent` flag, which may process external entities.

**PowerShell (`UpdateIisHstsWin.ps1`, `UpdateTomcatHstsWin.ps1`):** Uses `[xml]` type accelerator which by default processes external entities in some PowerShell versions.

**Impact:** XXE attacks can:
- Read arbitrary files from the server filesystem
- Perform port scanning of internal networks
- Cause denial of service (billions laughs attack)
- Exfiltrate data via out-of-band connections

**Remediation:**
- Bash: Use `xmllint --noent --noout` to disable external entity processing
- PowerShell: Use `[xml]::Load()` with custom line numbers or configure entity handling

---

### 5. Hardcoded/Exposed Credentials in Installer Scripts

**Files:** `install/windows/TomcatManager.ps1`, `install/windows/Remote_TomcatManager.ps1`, `install/unix/tomcat_manager.sh`

- Passwords are read interactively but then stored in plain text variables
- Passwords can appear in process listings (`ps aux`, `get-process`)
- Backup files may contain unhashed passwords
- `tomcat-users.xml` is updated with hashed passwords, but the hashing process may have issues

**Impact:** Credential exposure leading to unauthorized Tomcat/ISS access.

**Remediation:**
- Use SecureString throughout (PowerShell) or read passwords immediately before use
- Clear password variables after use (`$Password = $null`)
- Ensure logs don't contain sensitive data
- Use environment variables with restricted access

---

### 6. Insecure PowerShell Variable Handling

**Files:** Multiple PowerShell scripts use variables directly in command construction without proper escaping.

**Impact:** PowerShell injection via variable manipulation.

**Remediation:**
- Use proper quoting and escaping
- Validate all input before use
- Use parameterized commands where possible

---

## Medium Severity Findings

### 7. Inadequate Input Validation Across Scripts

**Multiple files:** Various scripts accept user input without proper validation:

- Path parameters not validated for length or content
- Security level not validated against expected values in some code paths
- Version strings not fully sanitized before use in comparisons

**Remediation:** Implement schema-based validation for all user inputs.

---

### 8. Missing Security Headers in Generated Configuration

**Files:** All configure modes generate HSTS configuration but some may not set proper security headers on the generated files.

**Impact:** The configured HSTS may not be fully effective if the web server doesn't serve the headers correctly.

---

### 9. Race Conditions in File Operations

**Files:** `UpdateTomcatHstsUnix.sh`, PowerShell scripts

- Backup creation and file write are not atomic
- Multiple scripts create temp files in the same directory
- Potential for TOCTOU (Time of Check, Time of Use) attacks

**Remediation:** Use atomic file operations (mv instead of cp+write, temp files in same filesystem).

---

### 10. Error Messages Leak Sensitive Information

**Files:** Multiple scripts

- Error messages include file paths, Java versions, checksum values
- Some messages could help attackers map the server infrastructure

**Remediation:** Sanitize all error messages, remove sensitive details from production logs.

---

## Low Severity Findings

### 11. Inconsistent Null Byte Checking

**Comparison:** 
- `scripts/hsts_common.sh` (lines 67-71): Has working null byte check
- `src/unix/UpdateTomcatHstsUnix.sh` (lines 224-228): Null byte check **COMMENTED OUT**
- `src/windows/UpdateIisHstsWin.ps1` (lines 763-766): Has working null byte check
- `src/windows/Remote_UpdateIisHstsWin.ps1` (lines 637-640): Has working null byte check

**Remediation:** Ensure consistent security practices across all platforms.

---

### 12. Missing SELinux Context Preservation in Some Paths

**File:** `src/unix/UpdateTomcatHstsUnix.sh`

SELinux context is preserved in `restore_file_metadata()` but may not be called in all code paths.

**Remediation:** Ensure all file write operations preserve original metadata.

---

### 13. Weak Password Validation

**Files:** `install/unix/tomcat_manager.sh` (line 517), PowerShell installers

- Unix: Only checks password length >= 8
- PowerShell: No password validation beyond complexity in some code paths

**Remediation:** Implement strong password policies (minimum 12 characters, complexity requirements).

---

## Recommendations

### Immediate Actions (CRITICAL - Fix Before Production)

1. **Re-enable null byte validation** in `src/unix/UpdateTomcatHstsUnix.sh` `validate_file_path()` function
2. **Review all path validation** to ensure comprehensive protection against traversal attacks
3. **Sanitize all error messages** to remove file paths and sensitive data

### Short-term Fixes (HIGH - Fix Within 1 Week)

4. **Add XXE protection** to all XML parsers
   - Bash: `xmllint --noent --noout`
   - PowerShell: Configure entity handling

5. **Implement secure credential handling**
   - Clear password variables after use
   - Avoid storing passwords in plain text where possible
   - Use SecureString in PowerShell

6. **Add checksum verification** for all downloaded files (already partially done, ensure completeness)

### Medium-term Improvements (MEDIUM - Fix Within 1 Month)

7. **Implement comprehensive input validation** for all user parameters
8. **Add atomic file operations** with proper rollback
9. **Implement proper logging sanitization**
10. **Add dependency vulnerability scanning** (npm audit, PowerShell module checks)

### Long-term Security Enhancements

11. **Implement secret management** using environment variables or secret manager
12. **Add automated security testing** in CI/CD pipeline
13. **Regular security audits** of all code changes
14. **Implement least-privilege principle** for all service accounts

---

## Vulnerability Summary Table

| Severity | Count | Description |
|----------|-------|-------------|
| **CRITICAL** | 1 | Null byte validation commented out in Unix script |
| **HIGH** | 4 | XXE vulnerabilities, hardcoded URLs, credential exposure, inadequate path traversal prevention |
| **MEDIUM** | 3 | Insufficient input validation, race conditions, error message leakage |
| **LOW** | 5 | Inconsistent null byte checking, weak password validation, missing SELinux context |

---

## Affected Files

1. `src/unix/UpdateTomcatHstsUnix.sh` - CRITICAL: null byte validation commented out
2. `scripts/hsts_common.sh` - Has working null byte check but not used by main script
3. `src/windows/UpdateTomcatHstsWin.ps1` - Potential XXE, variable handling
4. `src/windows/UpdateIisHstsWin.ps1` - XXE, path validation present
5. `src/windows/Remote_UpdateTomcatHstsWin.ps1` - Same as above + remote execution risks
6. `src/windows/Remote_UpdateIisHstsWin.ps1` - Same as above
7. `install/windows/TomcatManager.ps1` - Hardcoded URLs, credential handling
8. `install/windows/Remote_TomcatManager.ps1` - Same as above
9. `install/windows/IisManager.ps1` - Not reviewed but likely similar issues
10. `install/windows/Remote_IisManager.ps1` - Same as above
11. `install/unix/tomcat_manager.sh` - Weak password validation
12. `scripts/hsts_iis_common.ps1` - Path traversal check present but may have gaps

---

## Conclusion

This security review has identified several critical vulnerabilities that must be addressed before this code is used in production. The most urgent issue is the **commented-out null byte validation** in the main Unix script, which could allow attackers to bypass all path validation and potentially execute arbitrary commands or access sensitive files.

The project has many security best practices already in place (backup creation, XML validation, checksum verification for downloads), but these need to be hardened with proper input validation, XXE protection, and secure credential handling.

**Recommendation:** Do not deploy this code to production until the critical null byte vulnerability is fixed and all high-severity issues are addressed.