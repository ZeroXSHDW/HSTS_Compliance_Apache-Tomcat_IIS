# Changelog

All notable changes to the HSTS Compliance Tools project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2025-12-31

### 🎉 Initial Production Release

This is the first stable release of the HSTS Compliance Tools for Apache Tomcat and Microsoft IIS.

### Added

#### Core Features

- **Audit Mode**: Check HSTS configuration compliance without making changes
- **Configure Mode**: Automatically fix HSTS configuration to OWASP standards
- **Auto-Detection**: Automatically find Tomcat and IIS installations across common paths
- **Backup Support**: Automatic timestamped backups before any modifications
- **Dry Run**: Preview changes without applying them
- **XML Validation**: Validates XML structure before and after modifications
- **Idempotency**: Ensures exactly one compliant HSTS definition (removes duplicates)

#### Platform Support

- **Windows**: PowerShell scripts for Tomcat and IIS
- **Unix/Linux**: Bash scripts for Tomcat (Ubuntu, Debian, Kali, RHEL, CentOS)
- **Remote Execution**: Windows scripts support remote execution via PowerShell Remoting (WinRM)
- **Version Support**: Works with Tomcat 7.0+ and IIS 7.0+, including Tomcat 11.0 and native IIS 10.0+ HSTS

#### Enterprise Features

- **JSON Output**: Machine-readable output for SIEM/dashboard integration
- **Consolidated Reporting**: Single master report (JSON/CSV) for entire server fleet
- **Server List Files**: Execute on multiple servers from a list file
- **Multi-Instance Detection**: Discover all Tomcat/IIS instances on a single host
- **Report Generation**: Save detailed audit results for archival and compliance

#### Security Features

- Path traversal protection in all path-accepting parameters
- Null byte detection
- Symlink/junction detection and warnings
- Restricted permissions (600) for sensitive log files
- No hardcoded passwords or credentials

#### Installation Scripts

- `TomcatManager.ps1`: Windows Tomcat installation (7.0, 8.5, 9.0, 10.0, 10.1)
- `IisManager.ps1`: Windows IIS installation and configuration
- `tomcat_manager.sh`: Unix/Linux Tomcat installation
- Remote installation variants for all scripts

#### Documentation

- Comprehensive README with examples and troubleshooting
- INSTALLATION.md with step-by-step guides
- CONTRIBUTING.md with development guidelines
- VERIFICATION.md for testing procedures
- DEPLOYMENT_EMAIL_TEMPLATE.md for enterprise rollouts

#### Testing

- 5-scenario test suite for Windows (Tomcat and IIS)
- 4-scenario test suite for Unix/Linux (Tomcat)
- CI/CD pipeline with syntax validation, linting, and security scanning
- Automated release workflow with changelog generation

### Security

- All scripts follow OWASP HSTS Cheat Sheet recommendations
- Required: `max-age=31536000` (1 year)
- Required: `includeSubDomains`
- Optional: `preload` (allowed but not configured by default)

---

## [1.0.1] - 2026-12-03

### Fixed

#### Bash Script AWK Regex Bug Fix

- **Critical Bug Fix**: Fixed AWK regular expression syntax error in `remove_all_hsts_configs` function that caused configure mode to fail on Unix/Linux systems
  - The regex pattern `.*<` was causing AWK compilation errors due to improper escaping
  - Replaced with a more robust AWK script that properly handles single-line and multi-line filter/block removal
  - This fix resolves test failures in scenarios 1-4, 7-9, and 10 when applying HSTS configuration
- **Improved**: Enhanced XML filter removal logic to properly handle edge cases in Tomcat web.xml and context.xml files

### Security

- No security issues addressed in this patch release

### Testing

- All 25 Unix test scenarios now pass (previously 7 were failing)
- Test suite expanded with better coverage for Jakarta EE namespace (Tomcat 11)
- CI pipeline validates successfully

---

## [1.0.0] - 2025-12-31
