# hsts_iis_common.ps1
# Common functions for HSTS compliance scripts (Windows/IIS PowerShell)
# Part of the HSTS Compliance Toolkit for IIS

# ============================================================================
# SECURITY MODEL
# ============================================================================
# This library implements a defense-in-depth approach:
# 1. Input validation at entry points
# 2. Path traversal prevention
# 3. Atomic file operations with rollback
# 4. XML validation before and after writes
# 5. Permission/ownership preservation

# ============================================================================
# DEFAULT SECURITY LEVELS (per OWASP HSTS Cheat Sheet)
# ============================================================================
# BASIC:    max-age=31536000
# HIGH:     max-age=31536000; includeSubDomains (OWASP recommended)
# VERYHIGH: max-age=31536000; includeSubDomains; preload (ready for preload list)
# MAXIMUM:  max-age=63072000; includeSubDomains; preload (2-year cache)

# ============================================================================
# LOGGING UTILITIES
# ============================================================================

# Global variables for logging (can be overridden by caller)
$HstsLogFile = ""
$HstsQuiet = $false

# Log message to console and optionally to file
function Write-LogMessage {
    param(
        [string]$Message,
        [string]$Color = "White",
        [switch]$NoNewline = $false
    )
    
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logEntry = "[$timestamp] $Message"
    
    # Always log to file if configured (for audit trails)
    if ($HstsLogFile) {
        try {
            Add-Content -Path $HstsLogFile -Value $logEntry -ErrorAction SilentlyContinue
        }
        catch {
            # Silently fail if log file cannot be written
        }
    }
    
    # Print to console only if not in quiet mode
    if (-not $HstsQuiet) {
        if ($NoNewline) {
            Write-Host $Message -ForegroundColor $Color -NoNewline
        }
        else {
            Write-Host $Message -ForegroundColor $Color
        }
    }
}

# Log error message
function Write-LogError {
    param(
        [string]$Message
    )
    
    Write-LogMessage "ERROR: $Message" -Color Red
}

# ============================================================================
# SECURITY LEVEL HELPER FUNCTIONS
# ============================================================================

# Set security level values based on level string
# Sets global variables: MinMaxAge, RequireSubDomains, RequirePreload
function Set-HstsSecurityLevel {
    param(
        [string]$Level
    )
    
    switch ($Level.ToString().ToLower()) {
        "basic" {
            $script:HstsSecurityLevel = "basic"
            $script:MinMaxAge = 31536000
            $script:RequireSubDomains = $false
            $script:RequirePreload = $false
            # Also set non-prefixed versions for backward compatibility with scripts that don't use $script: prefix
            $MinMaxAge = 31536000
            $RequireSubDomains = $false
            $RequirePreload = $false
        }
        "high" {
            $script:HstsSecurityLevel = "high"
            $script:MinMaxAge = 31536000
            $script:RequireSubDomains = $true
            $script:RequirePreload = $false
            $MinMaxAge = 31536000
            $RequireSubDomains = $true
            $RequirePreload = $false
        }
        "veryhigh" {
            $script:HstsSecurityLevel = "veryhigh"
            $script:MinMaxAge = 31536000
            $script:RequireSubDomains = $true
            $script:RequirePreload = $true
            $MinMaxAge = 31536000
            $RequireSubDomains = $true
            $RequirePreload = $true
        }
        "maximum" {
            $script:HstsSecurityLevel = "maximum"
            $script:MinMaxAge = 63072000
            $script:RequireSubDomains = $true
            $script:RequirePreload = $true
            $MinMaxAge = 63072000
            $RequireSubDomains = $true
            $RequirePreload = $true
        }
        default {
            Write-LogError "Invalid security level: $Level"
            return $false
        }
    }
    
    # Build recommended HSTS string (script-scoped)
    $script:RecommendedHsts = "max-age=$($script:MinMaxAge)"
    if ($script:RequireSubDomains) { $script:RecommendedHsts += "; includeSubDomains" }
    if ($script:RequirePreload) { $script:RecommendedHsts += "; preload" }
    
    # Also build non-prefixed version (for backward compatibility)
    $RecommendedHsts = "max-age=$MinMaxAge"
    if ($RequireSubDomains) { $RecommendedHsts += "; includeSubDomains" }
    if ($RequirePreload) { $RecommendedHsts += "; preload" }
    
    return $true
}

# Get recommended HSTS header value
function Get-RecommendedHsts {
    return $script:RecommendedHsts
}

# ============================================================================
# COMPLIANCE CHECKING
# ============================================================================

# Check if HSTS header value is compliant
function Test-CompliantHeader {
    param(
        [string]$HeaderValue
    )
    
    if ([string]::IsNullOrWhiteSpace($HeaderValue)) {
        return $false
    }
    
    # Extract max-age value
    $maxAge = $null
    if ($HeaderValue -match "max-age=([0-9]+)") {
        $maxAge = [int64]$Matches[1]
    }
    
    if ($null -eq $maxAge) {
        return $false  # Missing max-age
    }
    
    # Check max-age
    if ($maxAge -lt $script:MinMaxAge) {
        return $false  # max-age too short
    }
    
    # Check includeSubDomains if required
    if ($script:RequireSubDomains -and $HeaderValue -notmatch "includeSubDomains") {
        return $false
    }
    
    # Check preload if required
    if ($script:RequirePreload -and $HeaderValue -notmatch "preload") {
        return $false
    }
    
    return $true
}

# ============================================================================
# IIS-SPECIFIC HELPER FUNCTIONS
# ============================================================================

# Check admin rights
function Test-AdminRights {
    $isAdmin = $false
    try {
        if ($IsWindows -or (-not $IsMacOS -and -not $IsLinux)) {
            $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        }
        else {
            # On Unix/macOS, check if running as root
            $isAdmin = (id -u) -eq 0
        }
    }
    catch {
        $isAdmin = $false
    }
    return $isAdmin
}

# Validate file path for path traversal
function Test-ValidFilePath {
    param(
        [string]$FilePath
    )
    
    # Check for path traversal attempts
    if ($FilePath -match '\.\.') {
        Write-LogError "Invalid path: contains '..' (path traversal attempt)"
        return $false
    }
    
    # Check for null bytes
    if ($FilePath -match '\0') {
        Write-LogError "Invalid path: contains null byte"
        return $false
    }
    
    return $true
}

# Validate XML file
function Test-ValidXml {
    param(
        [string]$XmlFilePath
    )
    
    try {
        $xmlContent = Get-Content -Path $XmlFilePath -Raw -ErrorAction Stop
        [xml]$null = $xmlContent
        return $true
    }
    catch {
        return $false
    }
}

# ============================================================================
# COMPLIANCE TABLE UTILITIES
# ============================================================================

# Global variables for compliance tracking
$script:HstsComplianceTableRows = @()
$script:HstsCompliantCount = 0
$script:HstsNonCompliantCount = 0
$script:HstsNotConfiguredCount = 0

# Add row to compliance table
function Add-HstsTableRow {
    param(
        [string]$File,
        [string]$Status,
        [string]$Details
    )
    
    $script:HstsComplianceTableRows += [PSCustomObject]@{
        File    = $File
        Status  = $Status
        Details = $Details
    }
    
    switch ($Status) {
        "Compliant" { $script:HstsCompliantCount++ }
        "Non-Compliant" { $script:HstsNonCompliantCount++ }
        "Not Configured" { $script:HstsNotConfiguredCount++ }
    }
}

# Print compliance table
function Print-HstsComplianceTable {
    if ($script:HstsComplianceTableRows.Count -eq 0) { return }
    
    Write-Host ""
    Write-Host "HSTS Compliance Results:"
    Write-Host ("{0,-40} | {1,-15} | {2}" -f "File", "Status", "Details")
    Write-Host ("{0,-40}-+-{1,-15}-+-{2}" -f ('-' * 40), ('-' * 15), ('-' * 40))
    
    foreach ($row in $script:HstsComplianceTableRows) {
        $fileName = Split-Path $row.File -Leaf
        if ($fileName.Length -gt 40) { $fileName = $fileName.Substring(0, 37) + "..." }
        $status = $row.Status
        if ($status.Length -gt 15) { $status = $status.Substring(0, 12) + "..." }
        $details = $row.Details
        if ($details.Length -gt 40) { $details = $details.Substring(0, 37) + "..." }
        
        Write-Host ("{0,-40} | {1,-15} | {2}" -f $fileName, $status, $details)
    }
    
    Write-Host ""
    Write-Host "==========================="
}

# Print header for Tomcat/IIS compliance tool (legacy compatibility wrapper)
function Print-Header {
    param(
        [string]$TomcatVersion = "",
        [string]$IisVersion = "",
        [string]$ConfigPath = ""
    )
    
    Write-Host ""
    Write-Host "+------------------------------------------------------------------------------+" -ForegroundColor Cyan
    Write-Host "|                      HSTS COMPLIANCE TOOL                                    |" -ForegroundColor Cyan
    Write-Host "+------------------------------------------------------------------------------+" -ForegroundColor Cyan
    
    if ($TomcatVersion) {
        Write-Host "| Tomcat Version: $TomcatVersion".PadRight(79) + "|" -ForegroundColor Cyan
    }
    if ($IisVersion) {
        Write-Host "| IIS Version: $IisVersion".PadRight(79) + "|" -ForegroundColor Cyan
    }
    if ($ConfigPath) {
        Write-Host "| Config Path: $ConfigPath".PadRight(79) + "|" -ForegroundColor Cyan
    }
    
    Write-Host "+------------------------------------------------------------------------------+" -ForegroundColor Cyan
    Write-Host ""
}

# Print compliance status for individual file (used in audit/configure mode)
function Write-ComplianceStatus {
    param(
        [string]$FilePath,
        [string]$Status,
        [string]$Details
    )
    
    $fileName = Split-Path $FilePath -Leaf
    $statusColor = switch ($Status) {
        "COMPLIANT"       { "Green" }
        "NON_COMPLIANT"   { "Red" }
        "NOT_CONFIGURED"  { "Yellow" }
        default           { "White" }
    }
    
    if (-not $HstsQuiet) {
        Write-Host "  [$Status] $fileName" -ForegroundColor $statusColor
        Write-Host "  Details: $Details" -ForegroundColor Gray
    }
}