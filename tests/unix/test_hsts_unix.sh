#!/bin/bash

# test_hsts_unix.sh
# Tests HSTS patching script for Tomcat on Unix/Linux
# Tests UpdateTomcatHstsUnix.sh

# Don't use set -e as we need to catch command failures
# and check their exit codes for testing purposes

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_FILE="$SCRIPT_DIR/TestHstsUnix.log"
TEST_DIR="$SCRIPT_DIR/HstsTest"
BACKUP_DIR="$SCRIPT_DIR/HstsTestBackup"
SCRIPT_PATH="$(dirname "$0")/../../src/unix/UpdateTomcatHstsUnix.sh"

# Test counters
TOTAL_TESTS=0
PASSED_TESTS=0
FAILED_TESTS=0

# Function to write log messages
write_log() {
    local message="$1"
    local level="${2:-INFO}"
    local log_message="[$(date '+%Y-%m-%d %H:%M:%S')] [$level] $message"
    echo "$log_message" >> "$LOG_FILE"
    echo "$log_message"
}

# Function to check test result
check_test() {
    local test_name="$1"
    local result="$2"
    local details="$3"
    
    TOTAL_TESTS=$((TOTAL_TESTS + 1))
    
    if [[ "$result" == "PASS" ]]; then
        PASSED_TESTS=$((PASSED_TESTS + 1))
        write_log "✓ PASS: $test_name"
    else
        FAILED_TESTS=$((FAILED_TESTS + 1))
        write_log "✗ FAIL: $test_name - $details" "ERROR"
    fi
}

write_log "Starting HSTS patching tests for Unix/Linux..."

# Check if script exists
if [ ! -f "$SCRIPT_PATH" ]; then
    write_log "ERROR: UpdateTomcatHstsUnix.sh not found at $SCRIPT_PATH" "ERROR"
    exit 1
fi

# Make script executable
chmod +x "$SCRIPT_PATH"

# Create test directories
if [ -d "$TEST_DIR" ]; then
    rm -rf "$TEST_DIR"
fi
mkdir -p "$TEST_DIR/conf"
mkdir -p "$BACKUP_DIR"

# Function to run configure test and verify output
configure_test() {
    local name="$1"
    local description="$2"
    local expected_result="$3"
    local version="${4:-9.0.50}"
    local security_level="${5:-high}"
    
    write_log "Testing: $description (Tomcat $version, security-level: $security_level)"
    
    # Create test web.xml and server.xml (required for detection) and RELEASE-NOTES for version detection
    local web_xml_path="$TEST_DIR/conf/web.xml"
    touch "$TEST_DIR/conf/server.xml"
    echo "Apache Tomcat Version $version" > "$TEST_DIR/RELEASE-NOTES"
    
    # Run configure mode (dry run)
    local output
    output=$("$SCRIPT_PATH" --mode configure --security-level "$security_level" --custom-conf="$TEST_DIR/conf" --dry-run --log-file="$TEST_DIR/dry_run.log" 2>&1)
    local exit_code=$?
    
    if [[ $exit_code -eq 0 ]] && echo "$output" | grep -q "SUCCESS"; then
        check_test "$name" "PASS" "Configure mode succeeded"
        
        if [[ -n "$expected_result" ]]; then
            # Check for expected result marker in output
            if echo "$output" | grep -qi "$expected_result"; then
                check_test "${name}_result_check" "PASS" "Expected result found: $expected_result"
            else
                check_test "${name}_result_check" "FAIL" "Expected result not found: $expected_result"
            fi
        fi
    else
        check_test "$name" "FAIL" "Configure mode failed (exit code: $exit_code)"
    fi
}

# Function to run audit test and verify output
audit_test() {
    local name="$1"
    local description="$2"
    local expected_status="$3"
    local version="${4:-9.0.50}"
    local security_level="${5:-high}"
    
    write_log "Testing: $description - audit mode (Tomcat $version, security-level: $security_level)"
    
    # Create test web.xml and server.xml (required for detection) and RELEASE-NOTES for version detection
    local web_xml_path="$TEST_DIR/conf/web.xml"
    touch "$TEST_DIR/conf/server.xml"
    echo "Apache Tomcat Version $version" > "$TEST_DIR/RELEASE-NOTES"
    
    # Run audit mode
    local output
    output=$("$SCRIPT_PATH" --mode audit --security-level "$security_level" --custom-conf="$TEST_DIR/conf" --log-file="$TEST_DIR/audit.log" 2>&1)
    local exit_code=$?
    
    if [[ "$expected_status" == "compliant" ]] && [[ $exit_code -eq 0 ]]; then
        check_test "$name" "PASS" "Audit correctly identified compliant config"
    elif [[ "$expected_status" == "noncompliant" ]] && [[ $exit_code -eq 1 ]]; then
        check_test "$name" "PASS" "Audit correctly identified non-compliant config"
    elif [[ "$expected_status" == "notconfigured" ]] && [[ $exit_code -eq 1 ]]; then
        check_test "$name" "PASS" "Audit correctly identified not configured"
    elif [[ "$expected_status" == "mixed" ]]; then
        # For mixed scenarios, just check that output contains breakdown
        if echo "$output" | grep -q "Audit Result Breakdown"; then
            check_test "$name" "PASS" "Audit produced breakdown output"
        else
            check_test "$name" "FAIL" "Audit missing breakdown output"
        fi
    else
        check_test "$name" "FAIL" "Unexpected audit result (exit code: $exit_code)"
    fi
}

# Scenario 1: No HSTS Header
write_log "Scenario 1: No HSTS Header"
web_xml_path="$TEST_DIR/conf/web.xml"
cat > "$web_xml_path" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://xmlns.jcp.org/xml/ns/javaee
                             http://xmlns.jcp.org/xml/ns/javaee/web-app_4_0.xsd"
         version="4.0">
    <display-name>Test Application</display-name>
</web-app>
EOF
configure_test "No_HSTS_Header" "Configuration with no HSTS header" "SUCCESS" "9.0.50" "high"
# Save original for restore
cp "$web_xml_path" "$BACKUP_DIR/web.xml.No_HSTS_Header"

# Scenario 2: Non-Compliant HSTS (Short MaxAge)
write_log "Scenario 2: Non-Compliant HSTS (Short MaxAge)"
cat > "$web_xml_path" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://xmlns.jcp.org/xml/ns/javaee
                               http://xmlns.jcp.org/xml/ns/javaee/web-app_4_0.xsd"
         version="4.0">
    <filter>
        <filter-name>HstsHeaderFilter</filter-name>
        <filter-class>org.apache.catalina.filters.HttpHeaderSecurityFilter</filter-class>
        <init-param>
            <param-name>hstsMaxAgeSeconds</param-name>
            <param-value>86400</param-value>
        </init-param>
        <init-param>
            <param-name>hstsIncludeSubDomains</param-name>
            <param-value>true</param-value>
        </init-param>
    </filter>
    <filter-mapping>
        <filter-name>HstsHeaderFilter</filter-name>
        <url-pattern>/*</url-pattern>
    </filter-mapping>
</web-app>
EOF
configure_test "Non_Compliant_HSTS_Short_MaxAge" "HSTS with max-age less than 31536000" "SUCCESS" "9.0.50" "high"
# Save original for restore
cp "$web_xml_path" "$BACKUP_DIR/web.xml.Non_Compliant_HSTS_Short_MaxAge"

# Scenario 3: Non-Compliant HSTS (No IncludeSubDomains)
write_log "Scenario 3: Non-Compliant HSTS (No IncludeSubDomains)"
cat > "$web_xml_path" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://xmlns.jcp.org/xml/ns/javaee
                               http://xmlns.jcp.org/xml/ns/javaee/web-app_4_0.xsd"
         version="4.0">
    <filter>
        <filter-name>HstsHeaderFilter</filter-name>
        <filter-class>org.apache.catalina.filters.HttpHeaderSecurityFilter</filter-class>
        <init-param>
            <param-name>hstsMaxAgeSeconds</param-name>
            <param-value>31536000</param-value>
        </init-param>
        <init-param>
            <param-name>hstsIncludeSubDomains</param-name>
            <param-value>false</param-value>
        </init-param>
    </filter>
    <filter-mapping>
        <filter-name>HstsHeaderFilter</filter-name>
        <url-pattern>/*</url-pattern>
    </filter-mapping>
</web-app>
EOF
configure_test "Non_Compliant_HSTS_No_IncludeSubDomains" "HSTS with max-age correct but missing includeSubDomains" "SUCCESS" "9.0.50" "high"
# Save original for restore
cp "$web_xml_path" "$BACKUP_DIR/web.xml.Non_Compliant_HSTS_No_IncludeSubDomains"

# Scenario 4: Compliant HSTS
write_log "Scenario 4: Compliant HSTS"
cat > "$web_xml_path" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://xmlns.jcp.org/xml/ns/javaee
                               http://xmlns.jcp.org/xml/ns/javaee/web-app_4_0.xsd"
         version="4.0">
    <filter>
        <filter-name>HstsHeaderFilter</filter-name>
        <filter-class>org.apache.catalina.filters.HttpHeaderSecurityFilter</filter-class>
        <init-param>
            <param-name>hstsMaxAgeSeconds</param-name>
            <param-value>31536000</param-value>
        </init-param>
        <init-param>
            <param-name>hstsIncludeSubDomains</param-name>
            <param-value>true</param-value>
        </init-param>
    </filter>
    <filter-mapping>
        <filter-name>HstsHeaderFilter</filter-name>
        <url-pattern>/*</url-pattern>
    </filter-mapping>
</web-app>
EOF
configure_test "Compliant_HSTS" "Already compliant HSTS configuration" "SUCCESS" "9.0.50" "high"
# Save original for restore
cp "$web_xml_path" "$BACKUP_DIR/web.xml.Compliant_HSTS"

# Scenario 5: Tomcat 11 with Jakarta Namespace
write_log "Scenario 5: Tomcat 11 with Jakarta Namespace"
cat > "$web_xml_path" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="https://jakarta.ee/xml/ns/jakartaee
                             https://jakarta.ee/xml/ns/jakartaee/web-app_5_0.xsd"
         version="5.0">
    <display-name>Jakarta Test App</display-name>
</web-app>
EOF
configure_test "Tomcat_11_Jakarta" "Tomcat 11 with jakarta.ee namespace" "SUCCESS" "11.0.0" "high"
# Save original for restore
cp "$web_xml_path" "$BACKUP_DIR/web.xml.Tomcat_11_Jakarta"

# Scenario 5b: Tomcat 11 with Jakarta Namespace + Non-Compliant HSTS Filter
write_log "Scenario 5b: Tomcat 11 with Jakarta Namespace + Non-Compliant HSTS Filter"
cat > "$web_xml_path" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="https://jakarta.ee/xml/ns/jakartaee
                             https://jakarta.ee/xml/ns/jakartaee/web-app_5_0.xsd"
         version="5.0">
    <filter>
        <filter-name>HstsHeaderFilter</filter-name>
        <filter-class>org.apache.catalina.filters.HttpHeaderSecurityFilter</filter-class>
        <init-param>
            <param-name>hstsMaxAgeSeconds</param-name>
            <param-value>86400</param-value>
        </init-param>
        <init-param>
            <param-name>hstsIncludeSubDomains</param-name>
            <param-value>true</param-value>
        </init-param>
    </filter>
    <filter-mapping>
        <filter-name>HstsHeaderFilter</filter-name>
        <url-pattern>/*</url-pattern>
    </filter-mapping>
</web-app>
EOF
configure_test "Jakarta_Non_Compliant_HSTS" "Jakarta namespace with short max-age HSTS filter" "SUCCESS" "11.0.0" "high"
# Save original for restore
cp "$web_xml_path" "$BACKUP_DIR/web.xml.Jakarta_Non_Compliant_HSTS"

# Scenario 6: JSON Reporting
write_log "Scenario 6: JSON Reporting"
cat > "$web_xml_path" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?><web-app version="4.0"></web-app>
EOF

json_output=$("$SCRIPT_PATH" --mode audit --custom-conf="$TEST_DIR/conf" --json --log-file="$TEST_DIR/json_test.log" 2>/dev/null || true)

if echo "$json_output" | grep -q '"hostname"' && echo "$json_output" | grep -q '"overall_status"'; then
    check_test "JSON_Reporting" "PASS" "JSON output format verified"
else
    check_test "JSON_Reporting" "FAIL" "JSON output format verification failed"
fi

# Scenario 7: Basic mode (no includeSubDomains required) - FIXED to pass security-level
write_log "Scenario 7: Basic Mode (no includeSubDomains required)"
cat > "$web_xml_path" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://xmlns.jcp.org/xml/ns/javaee
                               http://xmlns.jcp.org/xml/ns/javaee/web-app_4_0.xsd"
         version="4.0">
    <filter>
        <filter-name>HstsHeaderFilter</filter-name>
        <filter-class>org.apache.catalina.filters.HttpHeaderSecurityFilter</filter-class>
        <init-param>
            <param-name>hstsMaxAgeSeconds</param-name>
            <param-value>86400</param-value>
        </init-param>
    </filter>
    <filter-mapping>
        <filter-name>HstsHeaderFilter</filter-name>
        <url-pattern>/*</url-pattern>
    </filter-mapping>
</web-app>
EOF
configure_test "Basic_Mode" "HSTS with basic security level (max-age only, no includeSubDomains)" "SUCCESS" "9.0.50" "basic"
# Save original for restore
cp "$web_xml_path" "$BACKUP_DIR/web.xml.Basic_Mode"

# Scenario 8: Very High mode (with preload) - FIXED to pass security-level
write_log "Scenario 8: Very High Mode (with preload)"
cat > "$web_xml_path" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://xmlns.jcp.org/xml/ns/javaee
                               http://xmlns.jcp.org/xml/ns/javaee/web-app_4_0.xsd"
         version="4.0">
    <filter>
        <filter-name>HstsHeaderFilter</filter-name>
        <filter-class>org.apache.catalina.filters.HttpHeaderSecurityFilter</filter-class>
        <init-param>
            <param-name>hstsMaxAgeSeconds</param-name>
            <param-value>31536000</param-value>
        </init-param>
        <init-param>
            <param-name>hstsIncludeSubDomains</param-name>
            <param-value>true</param-value>
        </init-param>
        <init-param>
            <param-name>hstsPreload</param-name>
            <param-value>true</param-value>
        </init-param>
    </filter>
    <filter-mapping>
        <filter-name>HstsHeaderFilter</filter-name>
        <url-pattern>/*</url-pattern>
    </filter-mapping>
</web-app>
EOF
configure_test "Very_High_Mode" "HSTS with very high security level (max-age, includeSubDomains, preload)" "SUCCESS" "9.0.50" "veryhigh"
# Save original for restore
cp "$web_xml_path" "$BACKUP_DIR/web.xml.Very_High_Mode"

# Scenario 9: Maximum mode (2-year max-age) - FIXED to pass security-level
write_log "Scenario 9: Maximum Mode (2-year max-age=63072000, includeSubDomains, preload)"
cat > "$web_xml_path" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://xmlns.jcp.org/xml/ns/javaee
                             http://xmlns.jcp.org/xml/ns/javaee/web-app_4_0.xsd"
         version="4.0">
    <filter>
        <filter-name>HstsHeaderFilter</filter-name>
        <filter-class>org.apache.catalina.filters.HttpHeaderSecurityFilter</filter-class>
        <init-param>
            <param-name>hstsMaxAgeSeconds</param-name>
            <param-value>63072000</param-value>
        </init-param>
        <init-param>
            <param-name>hstsIncludeSubDomains</param-name>
            <param-value>true</param-value>
        </init-param>
        <init-param>
            <param-name>hstsPreload</param-name>
            <param-value>true</param-value>
        </init-param>
    </filter>
    <filter-mapping>
        <filter-name>HstsHeaderFilter</filter-name>
        <url-pattern>/*</url-pattern>
    </filter-mapping>
</web-app>
EOF
configure_test "Maximum_Mode" "HSTS with maximum security level (2-year max-age=63072000, includeSubDomains, preload)" "SUCCESS" "9.0.50" "maximum"
# Save original for restore
cp "$web_xml_path" "$BACKUP_DIR/web.xml.Maximum_Mode"

# Alternative test: Multiple HSTS definitions should be consolidated
write_log "Scenario 10: Multiple HSTS Definitions (consolidation)"
cat > "$web_xml_path" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://xmlns.jcp.org/xml/ns/javaee
                               http://xmlns.jcp.org/xml/ns/javaee/web-app_4_0.xsd"
         version="4.0">
    <filter>
        <filter-name>httpHeaderSecurity1</filter-name>
        <filter-class>org.apache.catalina.filters.HttpHeaderSecurityFilter</filter-class>
        <init-param>
            <param-name>hstsMaxAgeSeconds</param-name>
            <param-value>31536000</param-value>
        </init-param>
    </filter>
    <filter>
        <filter-name>httpHeaderSecurity2</filter-name>
        <filter-class>org.apache.catalina.filters.HttpHeaderSecurityFilter</filter-class>
        <init-param>
            <param-name>hstsMaxAgeSeconds</param-name>
            <param-value>86400</param-value>
        </init-param>
    </filter>
</web-app>
EOF

# Run configure test multiple definitions
output=$("$SCRIPT_PATH" --mode configure --security-level high --custom-conf="$TEST_DIR/conf" --dry-run --log-file="$TEST_DIR/dry_run.log" 2>&1)
if echo "$output" | grep -q "SUCCESS"; then
    check_test "Multiple_Definitions" "PASS" "Multiple HSTS definitions handled correctly"
else
    check_test "Multiple_Definitions" "FAIL" "Multiple HSTS definitions failed"
fi
# Save original for restore
cp "$web_xml_path" "$BACKUP_DIR/web.xml.Multiple_Definitions"

# Scenario 11: Direct header (non-filter) - max-age only
write_log "Scenario 11: Direct Header (max-age only)"
cat > "$web_xml_path" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://xmlns.jcp.org/xml/ns/javaee
                               http://xmlns.jcp.org/xml/ns/javaee/web-app_4_0.xsd"
         version="4.0">
    <display-name>Direct Header Test</display-name>
    <!-- Strict-Transport-Security: max-age=31536000 -->
</web-app>
EOF
audit_test "Direct_Header_MaxAge_Only" "Direct Strict-Transport-Security header with max-age only" "noncompliant" "9.0.50" "high"

# Scenario 12: Direct header (non-filter) - full compliant
write_log "Scenario 12: Direct Header (full compliant)"
cat > "$web_xml_path" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://xmlns.jcp.org/xml/ns/javaee
                               http://xmlns.jcp.org/xml/ns/javaee/web-app_4_0.xsd"
         version="4.0">
    <display-name>Direct Header Test</display-name>
    <!-- Strict-Transport-Security: max-age=31536000; includeSubDomains -->
</web-app>
EOF
audit_test "Direct_Header_Full_Compliant" "Direct Strict-Transport-Security header with max-age and includeSubDomains" "compliant" "9.0.50" "high"

# Scenario 13: Direct header with 2-year max-age and preload (maximum level)
write_log "Scenario 13: Direct Header (maximum level)"
cat > "$web_xml_path" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://xmlns.jcp.org/xml/ns/javaee
                               http://xmlns.jcp.org/xml/ns/javaee/web-app_4_0.xsd"
         version="4.0">
    <display-name>Direct Header Test</display-name>
    <!-- Strict-Transport-Security: max-age=63072000; includeSubDomains; preload -->
</web-app>
EOF
audit_test "Direct_Header_Maximum_Level" "Direct Strict-Transport-Security header with 2-year max-age, includeSubDomains, and preload" "compliant" "9.0.50" "maximum"

# Scenario 14: Mixed filter-based and direct headers
write_log "Scenario 14: Mixed Filter and Direct Headers"
cat > "$web_xml_path" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://xmlns.jcp.org/xml/ns/javaee
                               http://xmlns.jcp.org/xml/ns/javaee/web-app_4_0.xsd"
         version="4.0">
    <filter>
        <filter-name>HstsHeaderFilter</filter-name>
        <filter-class>org.apache.catalina.filters.HttpHeaderSecurityFilter</filter-class>
        <init-param>
            <param-name>hstsMaxAgeSeconds</param-name>
            <param-value>31536000</param-value>
        </init-param>
        <init-param>
            <param-name>hstsIncludeSubDomains</param-name>
            <param-value>true</param-value>
        </init-param>
    </filter>
    <filter-mapping>
        <filter-name>HstsHeaderFilter</filter-name>
        <url-pattern>/*</url-pattern>
    </filter-mapping>
    <!-- Mixed scenario: filter-based HSTS present -->
    <!-- Also has a direct HSTS header below -->
    Strict-Transport-Security "max-age=31536000; includeSubDomains"
</web-app>
EOF
configure_test "Mixed_Filter_And_Direct" "Mixed filter-based and direct HSTS headers" "SUCCESS" "9.0.50" "high"

# Scenario 15: Filter with hstsPreload param (Tomcat 9.0.35+)
write_log "Scenario 15: Filter with hstsPreload"
cat > "$web_xml_path" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://xmlns.jcp.org/xml/ns/javaee
                               http://xmlns.jcp.org/xml/ns/javaee/web-app_4_0.xsd"
         version="4.0">
    <filter>
        <filter-name>HstsHeaderFilter</filter-name>
        <filter-class>org.apache.catalina.filters.HttpHeaderSecurityFilter</filter-class>
        <init-param>
            <param-name>hstsMaxAgeSeconds</param-name>
            <param-value>31536000</param-value>
        </init-param>
        <init-param>
            <param-name>hstsIncludeSubDomains</param-name>
            <param-value>true</param-value>
        </init-param>
        <init-param>
            <param-name>hstsPreload</param-name>
            <param-value>true</param-value>
        </init-param>
    </filter>
    <filter-mapping>
        <filter-name>HstsHeaderFilter</filter-name>
        <url-pattern>/*</url-pattern>
    </filter-mapping>
</web-app>
EOF
audit_test "Filter_With_Preload" "Filter-based HSTS with preload enabled at veryhigh level" "compliant" "9.0.50" "veryhigh"

# Scenario 16: Filter missing preload at veryhigh level (non-compliant)
write_log "Scenario 16: Filter missing preload (veryhigh)"
cat > "$web_xml_path" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://xmlns.jcp.org/xml/ns/javaee
                               http://xmlns.jcp.org/xml/ns/javaee/web-app_4_0.xsd"
         version="4.0">
    <filter>
        <filter-name>HstsHeaderFilter</filter-name>
        <filter-class>org.apache.catalina.filters.HttpHeaderSecurityFilter</filter-class>
        <init-param>
            <param-name>hstsMaxAgeSeconds</param-name>
            <param-value>31536000</param-value>
        </init-param>
        <init-param>
            <param-name>hstsIncludeSubDomains</param-name>
            <param-value>true</param-value>
        </init-param>
    </filter>
    <filter-mapping>
        <filter-name>HstsHeaderFilter</filter-name>
        <url-pattern>/*</url-pattern>
    </filter-mapping>
</web-app>
EOF
audit_test "Filter_Missing_Preload_VeryHigh" "Filter-based HSTS missing preload at veryhigh level" "noncompliant" "9.0.50" "veryhigh"

# Print summary
write_log "========================================"
write_log "Test Summary"
write_log "========================================"
write_log "Total Tests: $TOTAL_TESTS"
write_log "Passed: $PASSED_TESTS"
write_log "Failed: $FAILED_TESTS"
write_log "========================================"

write_log "=== All HSTS tests completed ==="
write_log "Test log saved to: $LOG_FILE"
write_log "Test files saved to: $TEST_DIR"
write_log "Backups saved to: $BACKUP_DIR"

# Exit with appropriate code
if [[ $FAILED_TESTS -eq 0 ]]; then
    exit 0
else
    exit 1
fi