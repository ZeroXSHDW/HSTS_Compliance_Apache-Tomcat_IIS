# HSTS Compliance - Apache Tomcat & IIS Configuration

![Version](https://img.shields.io/badge/version-1.0.0-blue) ![License](https://img.shields.io/badge/license-MIT-green)

<p align="center"><img src="https://raw.githubusercontent.com/ZeroXSHDW/ZeroXSHDW/main/assets/zerodev-banner.svg" alt="ZeroDevLLC 3D cyber theme" width="100%"/></p>

## Overview

**Primary Purpose:** HSTS (HTTP Strict Transport Security) security configuration and compliance for Apache Tomcat and Microsoft IIS servers.

This project provides automated scripts to audit and configure HSTS headers in web server configurations following OWASP best practices:

- **Linux/Unix:** Apache Tomcat HSTS configuration (`src/unix/UpdateTomcatHstsUnix.sh`)
- **Windows:** Apache Tomcat and IIS HSTS configuration (`src/windows/`)

**Supporting Tools:** Installation scripts for setting up Tomcat and IIS environments

---

## Features

### HSTS Configuration Scripts (Primary)

- ✅ **Audit Mode** - Check HSTS configuration compliance (read-only, default)
- ✅ **Configure Mode** - Apply OWASP-compliant HSTS headers
- ✅ **Dry Run Support** - Preview changes without applying
- ✅ **Automatic Backups** - Create backups before modifications
- ✅ **XML Validation** - Validate configuration before and after changes
- ✅ **Idempotent** - Ensures exactly one compliant definition per file
- ✅ **Multiple File Processing** - Scan and fix all web.xml/web.config files
- ✅ **Remote Execution** (Windows) - Configure multiple servers via WinRM
- ✅ **Enterprise Reports** - JSON/CSV output for fleet-wide audits

### Directory Detection

- ✅ Environment variables (`CATALINA_HOME`, `CATALINA_BASE`, `IIS_PATH`, `WWWROOT`)
- ✅ Service/process detection (systemd, init.d, Windows services)
- ✅ Registry detection (Windows IIS)
- ✅ Standard path scanning (`/opt/tomcat`, `C:\inetpub`, etc.)
- ✅ Subdirectory scanning (finds all Tomcat/IIS instances)
- ✅ WebAdministration module (IIS PowerShell module)

### Security Features

- ✅ Path traversal protection
- ✅ Null byte detection
- ✅ Symlink/junction detection with warnings
- ✅ Permission checks
- ✅ SELinux context preservation
- ✅ Automatic backup creation

---

## Installation

```bash
git clone https://github.com/ZeroXSHDW/HSTS_Compliance_Apache-Tomcat_IIS.git
cd HSTS_Compliance_Apache-Tomcat_IIS
```

### Prerequisites

#### Tomcat (Unix/Linux)
- Bash shell
- `xmllint` (optional but recommended for XML validation) - `apt-get install libxml2-utils`
- Java 8+ installed
- Sudo/root access

#### Tomcat (Windows)
- PowerShell 5.1+
- Administrator privileges
- Java 8+ installed

#### IIS (Windows)
- PowerShell 5.1+
- Administrator privileges
- WebAdministration module (included with IIS Management Tools)

---

## Quick Start

### Audit HSTS Configuration (Check Current State)

**Linux/Unix - Tomcat:**
```bash
sudo ./src/unix/UpdateTomcatHstsUnix.sh --mode audit
```

**Windows - Tomcat:**
```powershell
.\src\windows\UpdateTomcatHstsWin.ps1 -Mode audit
```

**Windows - IIS:**
```powershell
.\src\windows\UpdateIisHstsWin.ps1 -Mode audit
```

### Configure HSTS (Apply Compliance)

**Linux/Unix - Tomcat:**
```bash
# Preview changes first (recommended)
sudo ./src/unix/UpdateTomcatHstsUnix.sh --mode configure --dry-run

# Apply changes
sudo ./src/unix/UpdateTomcatHstsUnix.sh --mode configure
```

**Windows - Tomcat:**
```powershell
# Preview changes first (recommended)
.\src\windows\UpdateTomcatHstsWin.ps1 -Mode configure -DryRun

# Apply changes
.\src\windows\UpdateTomcatHstsWin.ps1 -Mode configure
```

**Windows - IIS:**
```powershell
.\src\windows\UpdateIisHstsWin.ps1 -Mode configure
```

---

## Detailed Usage

### Unix/Linux Tomcat Script

```bash
# Usage
sudo ./src/unix/UpdateTomcatHstsUnix.sh [OPTIONS]

# Options
--mode <audit|configure>     Operation mode (default: audit)
--custom-conf <path>         Custom Tomcat conf directory (can be specified multiple times)
--custom-paths-file <file>   File with custom paths (one per line)
--security-level <level>     basic|high|veryhigh|maximum (default: high)
--json                       Output summary in JSON format
--report-file <path>         Save detailed JSON report
--dry-run                    Preview changes without applying (configure mode only)

# Examples
sudo ./src/unix/UpdateTomcatHstsUnix.sh                                    # Auto-detect and audit
sudo ./src/unix/UpdateTomcatHstsUnix.sh --mode audit --json               # JSON output
sudo ./src/unix/UpdateTomcatHstsUnix.sh --json --report-file=report.json  # Enterprise report
sudo ./src/unix/UpdateTomcatHstsUnix.sh --mode configure --dry-run         # Preview remediation
sudo ./src/unix/UpdateTomcatHstsUnix.sh --mode configure                  # Apply remediation
```

### Windows Scripts

#### Tomcat

```powershell
# Usage
.\src\windows\UpdateTomcatHstsWin.ps1 -Mode <audit|configure> [OPTIONS]

# Options
-Mode <audit|configure>       Operation mode (default: audit)
-CustomPaths <string[]>       Array of custom Tomcat paths
-Credential <PSCredential>    Credentials for remote execution
-DryRun                       Preview changes without applying
-SecurityLevel <string>       basic|high|veryhigh|maximum (default: high)

# Examples
.\src\windows\UpdateTomcatHstsWin.ps1 -Mode audit
.\src\windows\UpdateTomcatHstsWin.ps1 -Mode configure -DryRun
.\src\windows\UpdateTomcatHstsWin.ps1 -Mode configure -DryRun -CustomPaths @("C:\Tomcat\conf", "D:\Apps\Tomcat\conf")

# Remote execution (requires WinRM configured)
$cred = Get-Credential
.\src\windows\Remote_UpdateTomcatHstsWin.ps1 -ServerName "webserver01" -Mode audit -Credential $cred
```

#### IIS

```powershell
# Usage
.\src\windows\UpdateIisHstsWin.ps1 -Mode <audit|configure> [OPTIONS]

# Options
-Mode <audit|configure>       Operation mode (default: audit)
-CustomPaths <string[]>       Array of custom IIS paths
-Credential <PSCredential>    Credentials for remote execution

# Examples
.\src\windows\UpdateIisHstsWin.ps1 -Mode audit
.\src\windows\UpdateIisHstsWin.ps1 -Mode configure

# Remote execution
$cred = Get-Credential
.\src\windows\Remote_UpdateIisHstsWin.ps1 -ServerName "webserver01" -Mode configure -Credential $cred
```

---

## OWASP HSTS Compliance

The scripts implement OWASP-recommended HSTS configuration:

| Security Level | max-age | includeSubDomains | preload |
|----------------|---------|-------------------|---------|
| **basic** | 31536000 (1 year) | No | No |
| **high** (default) | 31536000 (1 year) | Yes | No |
| **veryhigh** | 31536000 (1 year) | Yes | Yes |
| **maximum** | 63072000 (2 years) | Yes | Yes |

**Recommended HSTS Header:**
```
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

---

## Platform Support

### Apache Tomcat

| Version | Status | Jakarta EE | Namespace |
|---------|--------|------------|-----------|
| **11.x** | ✅ Fully Supported | Yes | `jakarta.ee` |
| **10.1.x** | ✅ Fully Supported | Yes | `jakarta.ee` |
| **10.0.x** | ✅ Fully Supported | Yes | `jakarta.ee` |
| **9.0.x** | ✅ Fully Supported | No | `javax` |
| **8.5.x** | ✅ Fully Supported | No | `javax` |
| **8.0.x** | ✅ Fully Supported | No | `javax` |
| **7.0.x** | ✅ Fully Supported | No | `javax` |

### Microsoft IIS

| Version | Status | Native HSTS |
|---------|--------|-------------|
| **IIS 10.0+** | ✅ Fully Supported | Yes |
| **IIS 8.5** | ✅ Fully Supported | No |
| **IIS 8.0** | ✅ Fully Supported | No |
| **IIS 7.5** | ✅ Fully Supported | No |
| **IIS 7.0** | ✅ Fully Supported | No |

### Operating Systems

**Linux/Unix:** Ubuntu, Debian, RHEL, CentOS, Rocky Linux, AlmaLinux, Fedora, Arch, openSUSE, Kali

**Windows:** Windows Server 2016-2022, Windows 10-11

---

## Installation Scripts (Optional)

These scripts help set up Tomcat and IIS environments:

### Windows Tomcat Installation

```powershell
# Run as Administrator
cd install\windows
.\TomcatManager.ps1 -Action install -TomcatVersion 10.1
```

**Parameters:**
- `-Action` (required): `install` or `uninstall`
- `-TomcatVersion`: `7`, `8.5`, `9`, `10.0`, `10.1`
- `-Username`: Admin username (default: `tomcat`)
- `-Password` (required): Admin password
- `-Roles`: Comma-separated roles

### Unix/Linux Tomcat Installation

```bash
# Run as root or with sudo
cd install/unix
sudo ./tomcat_manager.sh -v 10.1 -u admin -w SecurePass123!
```

**Options:**
- `-p, --path`: Installation path (default: `/opt/tomcat`)
- `-v, --version`: Tomcat version
- `-u, --username`: Admin username
- `-w, --password`: Admin password (required)
- `-r, --roles`: Comma-separated roles
- `-s, --no-service`: Skip service installation
- `-f, --no-firewall`: Skip firewall configuration

### IIS Installation (Windows)

```powershell
# Run as Administrator
cd install\windows
.\IisManager.ps1 -Action install
```

**Options:**
- `-Action` (required): `install` or `uninstall`
- `-IncludeManagementTools`: Include IIS Manager (default: true)
- `-IncludeAspNet`: Include ASP.NET support (default: false)
- `-IncludeFtp`: Include FTP Server (default: false)

---

## Remote Execution (Windows)

Configure multiple servers remotely via PowerShell Remoting (WinRM):

```powershell
# Prerequisites
# - WinRM enabled on client and target servers
# - Administrator credentials
# - Network connectivity

# Tomcat remote configuration
$cred = Get-Credential
.\src\windows\Remote_UpdateTomcatHstsWin.ps1 `
    -ServerName @("server1", "server2", "server3") `
    -Mode configure `
    -Credential $cred

# IIS remote configuration
$cred = Get-Credential
.\install\windows\Remote_IisManager.ps1 `
    -ServerListFile "C:\servers.txt" `
    -Action install `
    -Credential $cred
```

**Authentication Methods:** The scripts automatically try Negotiate, Basic, Kerberos, and CredSSP

---

## Project Structure

```
HSTS_Compliance_Apache-Tomcat_IIS/
├── README.md                           Main documentation
├── CONTRIBUTING.md                     Contribution guidelines
├── LICENSE                             MIT License
├── VERSION                             Version info
├── .gitignore                            Git ignore patterns
├── assets/                             Project assets
├── src/                                PRIMARY: HSTS configuration scripts
│   ├── unix/
│   │   └── UpdateTomcatHstsUnix.sh      Unix/Linux Tomcat HSTS
│   └── windows/
│       ├── UpdateTomcatHstsWin.ps1       Windows Tomcat HSTS
│       ├── Remote_UpdateTomcatHstsWin.ps1 Remote Tomcat HSTS (WinRM)
│       ├── UpdateIisHstsWin.ps1          Windows IIS HSTS
│       └── Remote_UpdateIisHstsWin.ps1   Remote IIS HSTS (WinRM)
├── install/                            Supporting: Installation scripts
│   ├── README.md                       Installation scripts documentation
│   ├── windows/
│   │   ├── TomcatManager.ps1           Local Tomcat installer
│   │   ├── Remote_TomcatManager.ps1    Remote Tomcat installer
│   │   ├── IisManager.ps1              Local IIS installer
│   │   └── Remote_IisManager.ps1       Remote IIS installer
│   └── unix/
│       └── tomcat_manager.sh           Unix Tomcat installer
├── scripts/                            Shared library functions
│   ├── hsts_common.sh                  Unix common functions
│   └── hsts_iis_common.ps1             Windows common functions
├── tests/                              Test scripts
│   ├── README.md                       Test documentation
│   ├── unix/
│   │   └── test_hsts_unix.sh           Unix tests
│   ├── windows/
│   │   └── test_hsts_win.ps1           Windows tests
│   ├── run_all_tests.sh                Unix test runner
│   └── Run-AllTests.ps1                Windows test runner
├── examples/                           Example configuration files
│   ├── README.md                       Example documentation
│   ├── test_web.xml                    Tomcat web.xml example
│   └── test_web.config                 IIS web.config example
└── docs/                               Supplementary documentation
    ├── INSTALLATION.md                 Detailed installation guide
    ├── PLATFORM_SUPPORT.md             Platform compatibility matrix
    ├── TESTING.md                      Testing guide
    └── VERIFICATION.md                 Project verification report
```

---

## Testing

Run the comprehensive test suite to verify all functionality:

```bash
# Unix/Linux
cd tests
sudo ./run_all_tests.sh

# Windows
cd tests
.\Run-AllTests.ps1
```

**Test Coverage:**
- Audit and configure modes
- Dry run functionality
- XML validation
- Backup creation
- HSTS compliance detection and remediation
- Multiple file processing
- JSON/CSV report generation

---

## Output

### Console Output

```
Checking Tomcat HSTS Configuration...
================================================================================
Execution Time: 2026-12-06 14:30:00
HOSTNAME: webserver01
===========================

HSTS Compliance Results:
File                                 | Status          | Details
-----------------------------------------+-----------------+-----------------------------------------
web.xml                                 | Non-Compliant   | Missing includeSubDomains

===========================

Summary: 1 compliant, 1 non-compliant, 0 not configured
```

### JSON Output (Enterprise Reports)

```bash
sudo ./src/unix/UpdateTomcatHstsUnix.sh --mode audit --report-file=report.json
```

Output includes:
- Compliant headers detected
- Non-compliant headers found
- Files processed
- Remediation actions

---

## Security Considerations

⚠️ **Important Security Notes:**

1. **Run with appropriate privileges** - Scripts require read/write access to configuration files
2. **Always preview changes** - Use `--dry-run` or `-DryRun` before applying configurations
3. **Automatic backups** - Always created before modifications
4. **XML validation** - Both before and after changes
5. **Path validation** - Protection against path traversal attacks
6. **Symlink detection** - Warnings for symlinked configuration files

---

## Troubleshooting

### Common Issues

**Permission Denied:**
- Unix: Run with `sudo`
- Windows: Run PowerShell as Administrator

**Service Won't Start:**
- Check Tomcat logs: `logs/catalina.out`
- Verify Java installation and permissions
- Check configuration file validity

**XML Validation Fails:**
- Ensure `xmllint` is installed (`apt-get install libxml2-utils`)
- Review the XML syntax in your configuration files

**WinRM Connection Issues (Remote):**
- Enable PowerShell Remoting: `Enable-PSRemoting -Force`
- Configure TrustedHosts in workgroup environments
- Enable Basic authentication: `winrm set winrm/config/service/auth @{Basic="true"}`

---

## Version History

- **v1.0.0** - Initial release with full HSTS compliance support

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on how to contribute.

---

## Support

- 📖 [Installation Guide](docs/INSTALLATION.md) - Detailed setup instructions
- 📖 [Platform Support](docs/PLATFORM_SUPPORT.md) - Compatibility matrix
- 📖 [Testing Guide](docs/TESTING.md) - Running and writing tests
- 🐛 [GitHub Issues](https://github.com/ZeroXSHDW/HSTS_Compliance_Apache-Tomcat_IIS/issues) - Report bugs and request features

---