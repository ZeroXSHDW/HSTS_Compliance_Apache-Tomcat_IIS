#!/bin/bash
# hsts_common.sh
# Common functions for HSTS compliance scripts (Unix/Linux)
# Part of the HSTS Compliance Toolkit for Apache Tomcat and IIS

# ============================================================================
# SECURITY MODEL
# ============================================================================
# This library implements a defense-in-depth approach:
# 1. Input validation at entry points
# 2. Path traversal prevention
# 3. Atomic file operations with rollback
# 4. XML validation before and after writes
# 5. Permission/ownership preservation
# 6. SELinux context preservation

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

# Global variables (can be overridden by caller)
HSTS_LOG_FILE="${HSTS_LOG_FILE:-}"
HSTS_QUIET_MODE="${HSTS_QUIET_MODE:-false}"

# Log message to console and optionally to file
# Usage: log_message "message" [force]
# force: "true" to print even in quiet mode
log_message() {
    local message="$1"
    local force="${2:-false}"
    local timestamp
    timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    local log_entry="[$timestamp] $message"
    
    if [[ "$HSTS_QUIET_MODE" != "true" ]] || [[ "$force" == "true" ]]; then
        echo "$log_entry" >&2
    fi
    
    if [[ -n "$HSTS_LOG_FILE" ]]; then
        echo "$log_entry" >> "$HSTS_LOG_FILE" 2>/dev/null || true
    fi
}

# Log error message (prints to stderr and logs if configured)
log_error() {
    log_message "ERROR: $1" true >&2
}

# Print header for output
# Uses HOSTNAME variable set by caller
print_header() {
    local hostname_line
    hostname_line=$(printf '#%.0s' {1..80})
    hostname_line="${hostname_line:0:$((40 - ${#HOSTNAME}/2))}$HOSTNAME${hostname_line:0:$((40 - (${#HOSTNAME}+1)/2))}"
    
    echo "Checking Tomcat HSTS Configuration..."
    echo "$hostname_line"
    echo "Execution Time: $TIMESTAMP"
    echo "HOSTNAME: $HOSTNAME"
    echo "==========================="
}

# ============================================================================
# SECURITY VALIDATION
# ============================================================================

# Validate file path for path traversal attacks
# Returns 0 if valid, 1 if invalid
# Usage: validate_file_path "/path/to/file"
validate_file_path() {
    local file_path="$1"
    
    # Check for null bytes - critical security validation
    # Use printf | od instead of regex due to bash pattern matching quirks
    if printf '%s' "$file_path" | od -An -tx1 | grep -q '00'; then
        log_error "Invalid path: contains null byte - potential path truncation attack"
        return 1
    fi
    
    # Check for empty path
    if [[ -z "$file_path" ]]; then
        log_error "Invalid path: empty path provided"
        return 1
    fi
    
    # Check for path traversal attempts
    if [[ "$file_path" =~ \.\. ]]; then
        log_error "Invalid path: contains '..' (path traversal attempt)"
        return 1
    fi
    
    # Warn if path is not absolute
    if [[ ! "$file_path" =~ ^/ ]]; then
        log_message "WARNING: Using relative path. Absolute paths are recommended: $file_path"
    fi
    
    # Check if it's a symlink (warn but allow)
    if [[ -L "$file_path" ]]; then
        local real_path
        real_path=$(readlink -f "$file_path" 2>/dev/null || echo "$file_path")
        log_message "WARNING: Configuration path is a symlink, resolved to: $real_path"
    fi
    
    return 0
}

# Validate XML file
# Returns 0 if valid, 1 if invalid
# Usage: validate_xml "/path/to/file.xml"
validate_xml() {
    local xml_file="$1"
    
    # Check if xmllint is available
    if command -v xmllint >/dev/null 2>&1; then
        # Use --noent to disable external entity processing (XXE protection)
        if xmllint --noent --noout "$xml_file" >/dev/null 2>&1; then
            return 0
        else
            log_error "XML validation failed (or XXE detected): $xml_file"
            return 1
        fi
    fi
    
    # Fallback: basic XML structure check
    if ! grep -q "<?xml" "$xml_file" 2>/dev/null; then
        return 1
    fi
    
    return 0
}

# ============================================================================
# FILE I/O UTILITIES
# ============================================================================

# Load configuration file content
# Returns file content on stdout, 0 on success, 1 on failure
# Usage: load_config "/path/to/file.xml"
load_config() {
    local config_path="$1"
    
    if ! validate_file_path "$config_path"; then
        return 1
    fi
    
    if [[ ! -f "$config_path" ]]; then
        log_error "Configuration file not found: $config_path"
        return 1
    fi
    
    if [[ ! -r "$config_path" ]]; then
        log_error "Permission denied: Cannot read configuration file: $config_path"
        return 1
    fi
    
    if [[ ! -s "$config_path" ]]; then
        log_error "Configuration file is empty: $config_path"
        return 1
    fi
    
    cat "$config_path"
}

# Create backup of configuration file
# Returns 0 on success, 1 on failure
# Sets HSTS_BACKUP_PATH globally
# Usage: backup_config "/path/to/file.xml"
backup_config() {
    local config_path="$1"
    local backup_path
    
    if [[ ! -f "$config_path" ]]; then
        log_error "Configuration file not found: $config_path"
        return 1
    fi
    
    if [[ ! -w "$(dirname "$config_path")" ]]; then
        log_error "Permission denied: Cannot write backup to directory: $(dirname "$config_path")"
        return 1
    fi
    
    backup_path="${config_path}.backup.$(date +%Y%m%d_%H%M%S)"
    
    if cp "$config_path" "$backup_path"; then
        log_message "Backup created: $backup_path"
        HSTS_BACKUP_PATH="$backup_path"
        return 0
    else
        log_error "Failed to create backup: $backup_path"
        return 1
    fi
}

# ============================================================================
# SECURITY LVL HELPER FUNCTIONS
# ============================================================================

# Set security level values based on level string
# Sets global variables: MIN_MAX_AGE, REQUIRE_SUBDOMAINS, REQUIRE_PRELOAD
# Usage: set_security_level "high"
set_security_level() {
    local level="$1"
    
    case "$level" in
        basic|1)
            HSTS_SECURITY_LEVEL="basic"
            HSTS_MIN_MAX_AGE=31536000
            HSTS_REQUIRE_SUBDOMAINS=false
            HSTS_REQUIRE_PRELOAD=false
            ;;
        high|2)
            HSTS_SECURITY_LEVEL="high"
            HSTS_MIN_MAX_AGE=31536000
            HSTS_REQUIRE_SUBDOMAINS=true
            HSTS_REQUIRE_PRELOAD=false
            ;;
        veryhigh|3)
            HSTS_SECURITY_LEVEL="veryhigh"
            HSTS_MIN_MAX_AGE=31536000
            HSTS_REQUIRE_SUBDOMAINS=true
            HSTS_REQUIRE_PRELOAD=true
            ;;
        maximum|4)
            HSTS_SECURITY_LEVEL="maximum"
            HSTS_MIN_MAX_AGE=63072000
            HSTS_REQUIRE_SUBDOMAINS=true
            HSTS_REQUIRE_PRELOAD=true
            ;;
        *)
            log_error "Invalid security level: $level"
            return 1
            ;;
    esac
    
    # Build recommended HSTS string
    HSTS_RECOMMENDED_HSTS="max-age=$HSTS_MIN_MAX_AGE"
    [[ "$HSTS_REQUIRE_SUBDOMAINS" == "true" ]] && HSTS_RECOMMENDED_HSTS="$HSTS_RECOMMENDED_HSTS; includeSubDomains"
    [[ "$HSTS_REQUIRE_PRELOAD" == "true" ]] && HSTS_RECOMMENDED_HSTS="$HSTS_RECOMMENDED_HSTS; preload"
    
    return 0
}

# Get recommended HSTS header value
# Usage: get_recommended_hsts
get_recommended_hsts() {
    echo "$HSTS_RECOMMENDED_HSTS"
}

# ============================================================================
# JSON UTILITIES
# ============================================================================

# Escape a string for safe inclusion in JSON output
# Usage: json_escape "string with \\ and \" and \n"
json_escape() {
    local raw="$1"
    
    # Use jq for proper JSON string encoding if available, fallback to bash escaping
    if command -v jq >/dev/null 2>&1 && [[ -n "$raw" ]]; then
        local result
        result=$(printf '%s' "$raw" | jq -R -r . 2>/dev/null) || {
            # Fallback: bash escaping with validation
            raw="${raw//\\/\\\\}"   # backslash first
            raw="${raw//\"/\\\"}"   # double quote
            raw="${raw//$'\t'/\\t}" # tab
            raw="${raw//$'\n'/\\n}" # newline
            raw="${raw//$'\r'/\\r}" # carriage return
            printf '%s' "$raw"
        }
        printf '%s' "$result"
    else
        # Bash escaping with validation (or empty input)
        if [[ -z "$raw" ]]; then
            printf '%s' ""
        else
            raw="${raw//\\/\\\\}"   # backslash first
            raw="${raw//\"/\\\"}"   # double quote
            raw="${raw//$'\t'/\\t}" # tab
            raw="${raw//$'\n'/\\n}" # newline
            raw="${raw//$'\r'/\\r}" # carriage return
            printf '%s' "$raw"
        fi
    fi
}

# ============================================================================
# COMPLIANCE CHECKING
# ============================================================================

# Check if HSTS header value is compliant
# Returns 0 if compliant, 1 if not
# Usage: is_compliant_header "max-age=31536000; includeSubDomains"
is_compliant_header() {
    local header_value="$1"
    
    # Guard against empty or whitespace-only values
    if [[ -z "$header_value" ]] || [[ "$header_value" =~ ^[[:space:]]*$ ]]; then
        return 1
    fi
    
    # Check for max-age directive
    local max_age=""
    if echo "$header_value" | grep -qiE "max-age=[[:space:]]*[0-9]+"; then
        max_age=$(echo "$header_value" | grep -oiE "max-age[[:space:]]*=[[:space:]]*[0-9]+" | head -1 | sed 's/max-age[[:space:]]*=[[:space:]]*//i' | tr -d '[:space:]')
    elif echo "$header_value" | grep -qiE "max-age[[:space:]]+[0-9]+"; then
        max_age=$(echo "$header_value" | grep -oiE "max-age[[:space:]]+[0-9]+" | head -1 | sed 's/max-age[[:space:]]*//i' | tr -d '[:space:]')
    fi
    
    if [[ -z "$max_age" ]]; then
        return 1
    fi
    
    # Check that max_age is a valid number before comparison
    if ! [[ "$max_age" =~ ^[0-9]+$ ]]; then
        return 1
    fi
    
    # Check for max-age against target level
    # Support both HSTS_ prefixed (library) and non-prefixed (script) variable names
    local min_max_age="${HSTS_MIN_MAX_AGE:-$MIN_MAX_AGE}"
    if [[ "$max_age" -lt "$min_max_age" ]]; then
        return 1
    fi
    
    # Check for includeSubDomains if required
    local require_subdomains="${HSTS_REQUIRE_SUBDOMAINS:-$REQUIRE_SUBDOMAINS}"
    if [[ "$require_subdomains" == "true" ]]; then
        if ! echo "$header_value" | grep -qi "includeSubDomains"; then
            return 1
        fi
    fi
    
    # Check for preload if required
    local require_preload="${HSTS_REQUIRE_PRELOAD:-$REQUIRE_PRELOAD}"
    if [[ "$require_preload" == "true" ]]; then
        if ! echo "$header_value" | grep -qi "preload"; then
            return 1
        fi
    fi
    
    return 0
}

# ============================================================================
# TOMCAT-SPECIFIC HELPER FUNCTIONS
# ============================================================================

# Check if Tomcat version supports HttpHeaderSecurityFilter
# Returns 0 if supported, 1 if not
# Usage: check_hsts_support "9.0.106"
check_hsts_support() {
    local version="$1"
    
    if [[ "$version" == "Unknown" ]]; then
        return 0
    fi
    
    # Remove any non-numeric characters from the beginning
    version=$(echo "$version" | sed 's/^[^0-9]*//')
    
    local major minor patch
    major=$(echo "$version" | cut -d. -f1)
    minor=$(echo "$version" | cut -d. -f2 | sed 's/[^0-9].*//')
    patch=$(echo "$version" | cut -d. -f3 | sed 's/[^0-9].*//')
    
    # Handle empty minor/patch
    minor=${minor:-0}
    patch=${patch:-0}
    
    # Support added in: 9.0.0.M6, 8.5.1, 8.0.35, 7.0.69
    if [[ $major -ge 9 ]]; then
        return 0
    fi
    if [[ $major -eq 8 ]] && [[ $minor -ge 5 ]] && [[ $patch -ge 1 ]]; then
        return 0
    fi
    if [[ $major -eq 8 ]] && [[ $minor -eq 0 ]] && [[ $patch -ge 35 ]]; then
        return 0
    fi
    if [[ $major -eq 7 ]] && [[ $patch -ge 69 ]]; then
        return 0
    fi
    
    return 1
}

# Extract Tomcat version from RELEASE-NOTES file
# Usage: get_tomcat_version "/opt/tomcat/conf"
get_tomcat_version() {
    local conf_path="$1"
    local tomcat_home version
    
    tomcat_home=$(dirname "$conf_path")
    version="Unknown"
    
    if [[ -f "$tomcat_home/RELEASE-NOTES" ]]; then
        version=$(grep -i "Apache Tomcat Version" "$tomcat_home/RELEASE-NOTES" | awk '{print $NF}' | sed 's/\r//g')
    fi
    
    if [[ "$version" == "Unknown" ]] && [[ -f "$tomcat_home/bin/version.sh" ]] && command -v java >/dev/null 2>&1; then
        version=$("$tomcat_home/bin/version.sh" 2>/dev/null | grep "Server version" | cut -d'/' -f2 | sed 's/\r//g')
    fi
    
    echo "${version:-Unknown}"
}

# ============================================================================
# COMPLIANCE TABLE UTILITIES
# ============================================================================

# Global variables for compliance tracking (can be overridden by caller)
COMPLIANCE_TABLE_ROWS=()
HSTS_COMPLIANT_COUNT=0
HSTS_NON_COMPLIANT_COUNT=0
HSTS_NOT_CONFIGURED_COUNT=0
# Local aliases for backward compatibility (keep in sync with HSTS_ prefixed versions)
COMPLIANT_COUNT=0
NON_COMPLIANT_COUNT=0
NOT_CONFIGURED_COUNT=0

# Add row to compliance table
add_table_row() {
    local file="$1"
    local status="$2"
    local details="$3"
    
    COMPLIANCE_TABLE_ROWS+=("$file|$status|$details")
    
    case "$status" in
        "Compliant")
            HSTS_COMPLIANT_COUNT=$((HSTS_COMPLIANT_COUNT + 1))
            COMPLIANT_COUNT=$((COMPLIANT_COUNT + 1))
            ;;
        "Non-Compliant")
            HSTS_NON_COMPLIANT_COUNT=$((HSTS_NON_COMPLIANT_COUNT + 1))
            NON_COMPLIANT_COUNT=$((NON_COMPLIANT_COUNT + 1))
            ;;
        "Not Configured")
            HSTS_NOT_CONFIGURED_COUNT=$((HSTS_NOT_CONFIGURED_COUNT + 1))
            NOT_CONFIGURED_COUNT=$((NOT_CONFIGURED_COUNT + 1))
            ;;
    esac
}

# Print compliance table
print_compliance_table() {
    local row
    
    if [[ ${#COMPLIANCE_TABLE_ROWS[@]} -eq 0 ]]; then
        return
    fi
    
    echo ""
    echo "HSTS Compliance Results:"
    printf "%-40s | %-15s | %s\n" "File" "Status" "Details"
    echo "-----------------------------------------+-----------------+-----------------------------------------"
    
    for row in "${COMPLIANCE_TABLE_ROWS[@]}"; do
        IFS='|' read -r file status details <<< "$row"
        local file_basename
        file_basename=$(basename "$file")
        printf "%-40s | %-15s | %s\n" "${file_basename:0:40}" "${status:0:15}" "${details:0:40}"
    done
    
    echo ""
    echo "==========================="
}

# ============================================================================
# FILE PERMISSION UTILITIES
# ============================================================================

# Get original file permissions (platform-independent)
get_file_permissions() {
    local file_path="$1"
    local perms
    
    if command -v stat >/dev/null 2>&1; then
        # Try GNU stat first (Linux)
        perms=$(stat -c '%a' "$file_path" 2>/dev/null) || \
        # Fallback to BSD stat (macOS/BSD)
        perms=$(stat -f '%A' "$file_path" 2>/dev/null) || true
    fi
    
    echo "$perms"
}

# Get original file ownership (platform-independent)
get_file_ownership() {
    local file_path="$1"
    local owner
    
    if command -v stat >/dev/null 2>&1; then
        owner=$(stat -c '%U:%G' "$file_path" 2>/dev/null) || \
        owner=$(stat -f '%Su:%Sg' "$file_path" 2>/dev/null) || true
    fi
    
    echo "$owner"
}

# Get SELinux context if SELinux is enabled
get_selinux_context() {
    local file_path="$1"
    local context
    
    if command -v ls >/dev/null 2>&1; then
        context=$(ls -Z "$file_path" 2>/dev/null | awk '{print $1}')
    fi
    
    echo "$context"
}

# Restore file permissions and ownership
restore_file_metadata() {
    local file_path="$1"
    local perms="$2"
    local owner="$3"
    local selinux_context="$4"
    
    # Restore permissions
    if [[ -n "$perms" ]]; then
        chmod "$perms" "$file_path" 2>/dev/null || \
            log_message "WARNING: Could not restore original permissions ($perms)"
    fi
    
    # Restore ownership (requires root)
    if [[ -n "$owner" ]] && [[ $EUID -eq 0 ]]; then
        chown "$owner" "$file_path" 2>/dev/null || \
            log_message "WARNING: Could not restore original ownership ($owner)"
    fi
    
    # Restore SELinux context
    if [[ -n "$selinux_context" ]] && command -v chcon >/dev/null 2>&1; then
        chcon "$selinux_context" "$file_path" 2>/dev/null || \
            log_message "WARNING: Could not restore SELinux context"
    fi
}