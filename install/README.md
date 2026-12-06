# Installation Scripts

This directory contains cross-platform installation scripts for Apache Tomcat and Microsoft IIS, designed for automated deployment and configuration.

## Contents

| Script | Platform | Purpose |
|--------|----------|---------|
| `windows/TomcatManager.ps1` | Windows | Local Tomcat installation |
| `windows/Remote_TomcatManager.ps1` | Windows | Remote Tomcat installation (WinRM) |
| `windows/IisManager.ps1` | Windows | Local IIS installation |
| `windows/Remote_IisManager.ps1` | Windows | Remote IIS installation (WinRM) |
| `unix/tomcat_manager.sh` | Linux/Unix | Local Tomcat installation |

## Features

- ✅ Automatically downloads and installs the latest patch for the specified Tomcat version
- ✅ Detects or installs Java as needed (OpenJDK 8 or 11)
- ✅ Configures secure admin user(s) with hashed passwords
- ✅ Optionally installs as a service and configures firewall rules
- ✅ Robust error handling, logging, and backup of configuration files
- ✅ Supports Tomcat 7.0, 8.5, 9.0, 10.0, 10.1

---

## Windows: TomcatManager.ps1

### Usage

```powershell
# Run as Administrator in PowerShell
cd <repo-root>\install\windows

# Install Tomcat 9.0 with a secure user
.\TomcatManager.ps1 -Action install -TomcatVersion 9 -Username admin -Password MySecurePass! -Roles "manager-gui,admin-gui"
```

### Parameters

| Parameter | Required | Default | Description |
|-----------|----------|---------|-------------|
| `-Action` | Yes | - | Action to perform: `install` or `uninstall` |
| `-TomcatVersion` | Yes (install) | - | Tomcat major version: `7`, `8.5`, `9`, `10.0`, `10.1` |
| `-Username` | No | `tomcat` | Admin username |
| `-Password` | Yes | - | Admin password (no default - must be provided) |
| `-Roles` | No | `manager-gui,admin-gui` | Comma-separated roles |
| `-StartMode` | No | `service` | Start mode: `service` or `bat` |

> **Security Notice:** The `-Password` parameter is now required with no default value. You will be prompted to enter a password if not provided, or use `-Password` parameter directly.

### What it does

1. Downloads the latest available patch for the specified Tomcat version
2. Installs Java if not found (OpenJDK 8 for Tomcat 7, OpenJDK 11 for others)
3. Extracts Tomcat to `C:\tomcat`
4. Configures the admin user with a secure password hash
5. Installs Tomcat as a Windows service
6. Sets environment variables (`JAVA_HOME`, `CATALINA_HOME`)
7. Logs all actions to `$env:TEMP\TomcatManager.log`

### Examples

```powershell
# Install Tomcat 10.1 (will prompt for password)
.\TomcatManager.ps1 -Action install -TomcatVersion 10.1

# Install Tomcat 9.0 with custom credentials
.\TomcatManager.ps1 -Action install -TomcatVersion 9 -Username admin -Password SecurePass123! -Roles "manager-gui,admin-gui"

# Uninstall Tomcat
.\TomcatManager.ps1 -Action uninstall
```

---

## Windows: IisManager.ps1

### Usage

```powershell
# Run as Administrator in PowerShell
cd <repo-root>\install\windows

# Install IIS with default features
.\IisManager.ps1 -Action install
```

### Parameters

| Parameter | Required | Default | Description |
|-----------|----------|---------|-------------|
| `-Action` | Yes | - | Action to perform: `install` or `uninstall` |
| `-IncludeManagementTools` | No | `true` | Include IIS Management Tools |
| `-IncludeAspNet` | No | `false` | Include ASP.NET support |
| `-IncludeFtp` | No | `false` | Include FTP Server |

### What it does

1. Installs IIS with core web server features
2. Optionally includes Management Tools, ASP.NET support, and FTP Server
3. Verifies installation and starts IIS service
4. Logs all actions to `$env:TEMP\IisManager.log`

### Examples

```powershell
# Install IIS with default features (includes Management Tools)
.\IisManager.ps1 -Action install

# Install IIS with ASP.NET and FTP support
.\IisManager.ps1 -Action install -IncludeAspNet -IncludeFtp

# Install IIS without Management Tools
.\IisManager.ps1 -Action install -IncludeManagementTools:$false

# Uninstall IIS
.\IisManager.ps1 -Action uninstall
```

### Installed Features

- Core IIS web server components
- HTTP error pages, logging, compression
- Static content, default documents, directory browsing
- Security features (authentication, authorization, request filtering)
- Management Tools (IIS Manager, PowerShell cmdlets) - if enabled
- ASP.NET support - if enabled
- FTP Server - if enabled

### Default Website

- **Location:** `C:\inetpub\wwwroot`
- **URL:** `http://localhost`
- **Service:** `W3SVC` (World Wide Web Publishing Service)

---

## Unix: tomcat_manager.sh

### Usage

```bash
# Run as root or with sudo
cd <repo-root>/install/unix

# Install Tomcat 9.0 with a secure user
sudo ./tomcat_manager.sh -v 9.0 -u admin -w MySecurePass! -r manager,admin
```

### Options

| Option | Description |
|--------|-------------|
| `-p, --path` | Installation path (default: `/opt/tomcat`) |
| `-v, --version` | Tomcat major version: `7.0`, `8.5`, `9.0`, `10.0`, `10.1` |
| `-u, --username` | Admin username (default: `tomcat`) |
| `-w, --password` | Admin password (**required**, will prompt if not provided) |
| `-r, --roles` | Comma-separated roles (default: `manager,admin`) |
| `-s, --no-service` | Skip service installation |
| `-f, --no-firewall` | Skip firewall configuration |

> **Security Notice:** The `-w/--password` parameter is now **required**. If not provided, the script will prompt for it interactively.

### What it does

1. Downloads and extracts the latest patch for the specified Tomcat version
2. Installs Java if not found (OpenJDK 11 for most versions)
3. Configures secure admin user(s) with hashed passwords
4. Optionally installs as a systemd service and configures firewall
5. Logs all actions to `~/TomcatManager.log`

### Examples

```bash
# Install Tomcat 10.1 (will prompt for password)
sudo ./tomcat_manager.sh -v 10.1

# Install Tomcat 9.0 with custom path, credentials, and roles
sudo ./tomcat_manager.sh -p /opt/tomcat -v 9.0 -u admin -w SecurePass123! -r manager,admin

# Install without service or firewall configuration (password still required)
sudo ./tomcat_manager.sh -v 9.0 -s -f
```

### Log Files

| Platform | Log Location |
|----------|--------------|
| Windows Tomcat | `$env:TEMP\TomcatManager.log` |
| Windows IIS | `$env:TEMP\IisManager.log` |
| Unix | `~/TomcatManager.log` |

---

## Remote Installation (Windows)

The remote installation scripts allow you to install Tomcat or IIS on multiple Windows servers remotely via PowerShell Remoting (WinRM).

### Prerequisites

- ✅ PowerShell Remoting (WinRM) enabled on both client and target servers
- ✅ Administrator credentials on target servers
- ✅ Network connectivity to target servers
- ⚠️ See [INSTALLATION.md](../INSTALLATION.md) for WinRM setup instructions

---

### Remote_TomcatManager.ps1

#### Usage

```powershell
# Run as Administrator on CLIENT machine
cd <repo-root>\install\windows

# Install Tomcat 10.1 on multiple servers
$cred = Get-Credential
.\Remote_TomcatManager.ps1 -ServerName @("server1", "server2", "server3") -Action install -TomcatVersion 10.1 -Credential $cred

# Using server list file
# Create C:\servers.txt:
# webserver01.example.com
# webserver02.example.com
$cred = Get-Credential
.\Remote_TomcatManager.ps1 -ServerListFile "C:\servers.txt" -Action install -TomcatVersion 9.0 -Credential $cred

# Uninstall Tomcat on multiple servers
.\Remote_TomcatManager.ps1 -ServerName @("server1", "server2") -Action uninstall -Credential $cred
```

#### Parameters

| Parameter | Required | Default | Description |
|-----------|----------|---------|-------------|
| `-ServerName` | No | - | Array of server names: `@("server1", "server2")` |
| `-ServerListFile` | No | - | Path to file with server names (one per line, comments with `#` supported) |
| `-Action` | Yes | - | Action: `install` or `uninstall` |
| `-TomcatVersion` | Yes (install) | - | Tomcat version: `7`, `8.5`, `9`, `10.0`, `10.1` |
| `-Username` | No | `tomcat` | Admin username |
| `-Password` | Yes | - | Admin password (no default) |
| `-Roles` | No | `manager-gui,admin-gui` | Comma-separated roles |
| `-StartMode` | No | `service` | `service` or `bat` |
| `-Credential` | No | Current user | PSCredential for authentication |

> **Security Notice:** The `-Password` parameter is now required with no default value.

#### What it does

1. Connects to each target server via PowerShell Remoting
2. Executes Tomcat installation/uninstallation on remote servers
3. Automatically tries multiple authentication methods (Negotiate, Basic, Kerberos, CredSSP)
4. Logs all actions to `$env:TEMP\TomcatManager.log` on each remote server

---

### Remote_IisManager.ps1

#### Usage

```powershell
# Run as Administrator on CLIENT machine
cd <repo-root>\install\windows

# Install IIS on multiple servers
$cred = Get-Credential
.\Remote_IisManager.ps1 -ServerName @("server1", "server2") -Action install -Credential $cred

# Install IIS with ASP.NET and FTP on multiple servers
.\Remote_IisManager.ps1 -ServerName @("server1", "server2") -Action install -IncludeAspNet -IncludeFtp -Credential $cred

# Uninstall IIS on multiple servers
.\Remote_IisManager.ps1 -ServerListFile "C:\servers.txt" -Action uninstall -Credential $cred
```

#### Parameters

| Parameter | Required | Default | Description |
|-----------|----------|---------|-------------|
| `-ServerName` | No | - | Array of server names |
| `-ServerListFile` | No | - | Path to file with server names |
| `-Action` | Yes | - | Action: `install` or `uninstall` |
| `-IncludeManagementTools` | No | `true` | Include IIS Management Tools |
| `-IncludeAspNet` | No | `false` | Include ASP.NET support |
| `-IncludeFtp` | No | `false` | Include FTP Server |
| `-Credential` | No | Current user | PSCredential for authentication |

#### What it does

1. Connects to each target server via PowerShell Remoting
2. Executes IIS installation/uninstallation on remote servers
3. Automatically tries multiple authentication methods
4. Logs all actions to `$env:TEMP\IisManager.log` on each remote server

---

## Remote Script Features

- **Multiple Authentication Methods:** Automatically tries Negotiate, Basic, Kerberos, and CredSSP
- **Server List Files:** Support for comments (lines starting with `#`) in server list files
- **Error Resilience:** Continues processing other servers if one fails
- **Detailed Logging:** Logs are written to each remote server's temp directory
- **Credential Management:** Supports both credential-based and current user authentication

---

## Remote Script Examples

### Install Tomcat 10.1 on multiple servers:

```powershell
$cred = Get-Credential
.\Remote_TomcatManager.ps1 `
    -ServerName @("webserver01.example.com", "webserver02.example.com") `
    -Action install `
    -TomcatVersion 10.1 `
    -Username admin `
    -Password SecurePass123! `
    -Credential $cred
```

### Install IIS with all features using server list:

```powershell
# Create C:\iis_servers.txt:
# webserver01.example.com
# webserver02.example.com
# webserver03.example.com

$cred = Get-Credential
.\Remote_IisManager.ps1 `
    -ServerListFile "C:\iis_servers.txt" `
    -Action install `
    -IncludeManagementTools `
    -IncludeAspNet `
    -IncludeFtp `
    -Credential $cred
```

### Uninstall Tomcat on all servers in list:

```powershell
$cred = Get-Credential
.\Remote_TomcatManager.ps1 -ServerListFile "C:\servers.txt" -Action uninstall -Credential $cred
```

---

## Troubleshooting Remote Scripts

### Error: "Cannot connect to remote server"

- ✅ Ensure WinRM is enabled on both client and target servers
- ✅ Verify firewall rules allow WinRM traffic (port 5985)
- ✅ Check network connectivity: `Test-NetConnection -ComputerName server1 -Port 5985`

### Error: "Access Denied"

- ✅ Ensure credentials have administrator privileges on target servers
- ✅ For workgroup environments, enable Basic authentication:
  ```powershell
  winrm set winrm/config/service/auth @{Basic="true"}
  ```
- ✅ Configure TrustedHosts on client machine if using workgroup

### Error: "Authentication failed"

- ✅ Try using FQDN instead of hostname
- ✅ Verify credentials are correct
- ✅ Check if account is locked or disabled

For detailed WinRM setup instructions, see [INSTALLATION.md](../INSTALLATION.md).

---

## Next Steps

After installation using these scripts, use the HSTS configuration scripts to secure your servers:

### Windows Tomcat HSTS Configuration

```powershell
.\src\windows\UpdateTomcatHstsWin.ps1 -Mode audit    # Check current state
.\src\windows\UpdateTomcatHstsWin.ps1 -Mode configure # Apply HSTS
```

### Windows IIS HSTS Configuration

```powershell
.\src\windows\UpdateIisHstsWin.ps1 -Mode audit    # Check current state
.\src\windows\UpdateIisHstsWin.ps1 -Mode configure # Apply HSTS
```

### Unix/Linux Tomcat HSTS Configuration

```bash
sudo ./src/unix/UpdateTomcatHstsUnix.sh --mode audit    # Check current state
sudo ./src/unix/UpdateTomcatHstsUnix.sh --mode configure # Apply HSTS
```

For detailed usage instructions, see the main [README.md](../README.md) and [INSTALLATION.md](../docs/INSTALLATION.md).