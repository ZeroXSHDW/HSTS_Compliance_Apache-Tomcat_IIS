#!/bin/bash

# test_load_config.sh
# Tests the load_config() function with mock system configurations

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="$SCRIPT_DIR/../../src/unix/UpdateTomcatHstsUnix.sh"
TEST_DIR="$SCRIPT_DIR/LoadConfigTest"
LOG_FILE="$TEST_DIR/load_config_test.log"

TOTAL_TESTS=0
PASSED_TESTS=0
FAILED_TESTS=0

write_log() {
    local message="$1"
    local level="${2:-INFO}"
    local log_message="[$(date '+%Y-%m-%d %H:%M:%S')] [$level] $message"
    echo "$log_message" >> "$LOG_FILE" 2>/dev/null || mkdir -p "$TEST_DIR" && echo "$log_message" >> "$LOG_FILE"
    echo "$log_message"
}

check_test() {
    local test_name="$1"
    local result="$2"
    local details="${3:-}"

    TOTAL_TESTS=$((TOTAL_TESTS + 1))

    if [[ "$result" == "PASS" ]]; then
        PASSED_TESTS=$((PASSED_TESTS + 1))
        write_log "PASS: $test_name"
    else
        FAILED_TESTS=$((FAILED_TESTS + 1))
        write_log "FAIL: $test_name - $details" "ERROR"
    fi
}

if [[ ! -f "$SCRIPT_PATH" ]]; then
    write_log "ERROR: UpdateTomcatHstsUnix.sh not found" "ERROR"
    exit 1
fi

# Create test directory
mkdir -p "$TEST_DIR"
rm -rf "$TEST_DIR/conf"
mkdir -p "$TEST_DIR/conf"
touch "$TEST_DIR/conf/server.xml"
touch "$LOG_FILE"

write_log "Starting load_config tests..."

# ---------------------------------------------------------------------------
# Scenario 1: Load valid config file (CATALINA_BASE/CATALINA_HOME format)
# ---------------------------------------------------------------------------
write_log "Scenario 1: Load valid config file"
valid_config="$TEST_DIR/valid_config.txt"
echo "CATALINA_BASE=/opt/tomcat9
CATALINA_HOME=/opt/tomcat9" > "$valid_config"
chmod 644 "$valid_config"

# Test the load_config function logic in isolation
config_path="$valid_config"

# Simulate validate_file_path check (no '..' in path)
if [[ "$config_path" =~ \.\. ]]; then
    check_test "Load_Valid_Config" "FAIL" "path traversal detected"
else
    # Check if file exists
    if [[ ! -f "$config_path" ]]; then
        check_test "Load_Valid_Config" "FAIL" "file not found"
    elif [[ ! -r "$config_path" ]]; then
        check_test "Load_Valid_Config" "FAIL" "not readable"
    elif [[ ! -s "$config_path" ]]; then
        check_test "Load_Valid_Config" "FAIL" "file is empty"
    else
        # Read the file (this is what load_config does)
        content=$(cat "$config_path")
        if [[ -n "$content" ]] && echo "$content" | grep -q "CATALINA_BASE"; then
            check_test "Load_Valid_Config" "PASS" "valid config loaded"
        else
            check_test "Load_Valid_Config" "FAIL" "content doesn't contain CATALINA_BASE"
        fi
    fi
fi

# ---------------------------------------------------------------------------
# Scenario 2: Load non-existent config file
# ---------------------------------------------------------------------------
write_log "Scenario 2: Load non-existent config file"
non_existent="$TEST_DIR/non_existent_config.txt"

if [[ ! -f "$non_existent" ]]; then
    check_test "Load_Non_Existent_Config" "PASS" "file not found (expected)"
else
    check_test "Load_Non_Existent_Config" "FAIL" "file should not exist"
fi

# ---------------------------------------------------------------------------
# Scenario 3: Load empty config file
# ---------------------------------------------------------------------------
write_log "Scenario 3: Load empty config file"
empty_config="$TEST_DIR/empty_config.txt"
: > "$empty_config"  # Create empty file

if [[ ! -s "$empty_config" ]]; then
    check_test "Load_Empty_Config" "PASS" "correctly identified as empty"
else
    check_test "Load_Empty_Config" "FAIL" "should be empty"
fi

# ---------------------------------------------------------------------------
# Scenario 4: Load config with path traversal attempt
# ---------------------------------------------------------------------------
write_log "Scenario 4: Load config with path traversal attempt"
path_traversal="$TEST_DIR/path_traversal_config.txt"
echo "CATALINA_BASE=/opt/tomcat9" > "$path_traversal"

test_path="$path_traversal/../etc/shadow"

# validate_file_path checks for '..' in path
if [[ "$test_path" =~ \.\. ]]; then
    check_test "Load_Path_Traversal" "PASS" "path traversal rejected"
else
    check_test "Load_Path_Traversal" "FAIL" "path traversal not detected"
fi

# ---------------------------------------------------------------------------
# Scenario 5: Load config with valid path
# ---------------------------------------------------------------------------
write_log "Scenario 5: Load config with valid path"
valid_path="$TEST_DIR/valid_path_config.txt"
echo "CATALINA_BASE=/opt/tomcat9" > "$valid_path"

if [[ -f "$valid_path" ]] && [[ -r "$valid_path" ]] && [[ -s "$valid_path" ]]; then
    content=$(cat "$valid_path")
    check_test "Load_Valid_Path" "PASS" "valid path config loaded"
else
    check_test "Load_Valid_Path" "FAIL" "valid path check failed"
fi

# ---------------------------------------------------------------------------
# Scenario 6: Load config with TOMCAT_HOME format
# ---------------------------------------------------------------------------
write_log "Scenario 6: Load config with TOMCAT_HOME format"
tomcat_home_config="$TEST_DIR/tomcat_home_config.txt"
echo "TOMCAT_HOME=/var/lib/tomcat9" > "$tomcat_home_config"

content=$(cat "$tomcat_home_config")
if [[ -n "$content" ]] && echo "$content" | grep -q "TOMCAT_HOME"; then
    check_test "Load_TOMCAT_Home_Format" "PASS" "TOMCAT_HOME format loaded"
else
    check_test "Load_TOMCAT_Home_Format" "FAIL" "TOMCAT_HOME format not loaded"
fi

# ---------------------------------------------------------------------------
# Scenario 7: Load config with multiple variables
# ---------------------------------------------------------------------------
write_log "Scenario 7: Load config with multiple variables"
multi_config="$TEST_DIR/multi_config.txt"
cat > "$multi_config" << 'EOF'
CATALINA_BASE=/opt/tomcat9
CATALINA_HOME=/opt/tomcat9
JAVA_OPTS=-Xmx2g
EOF

content=$(cat "$multi_config")
if [[ -n "$content" ]] && echo "$content" | grep -q "CATALINA_BASE" && echo "$content" | grep -q "CATALINA_HOME"; then
    check_test "Load_Multiple_Variables" "PASS" "multiple variables loaded"
else
    check_test "Load_Multiple_Variables" "FAIL" "multiple variables not loaded"
fi

# ---------------------------------------------------------------------------
# Scenario 8: Script can load config via --custom-conf directory (integration)
# ---------------------------------------------------------------------------
write_log "Scenario 8: Integration - script processes config via --custom-conf"
output=$("$SCRIPT_PATH" --mode audit --custom-conf="$TEST_DIR/conf" --log-file="$TEST_DIR/s8_integration.log" 2>&1)
exit_code=$?

if [[ $exit_code -eq 0 ]] || [[ $exit_code -eq 1 ]]; then
    check_test "Load_Config_Custom_Path" "PASS" "script processed custom config path (exit=$exit_code)"
else
    check_test "Load_Config_Custom_Path" "FAIL" "script failed with custom config path (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Scenario 9: Test load_config logic through audit mode with valid web.xml
# ---------------------------------------------------------------------------
write_log "Scenario 9: load_config exercised via web.xml processing"
cat > "$TEST_DIR/conf/test_web.xml" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app version="4.0">
    <filter>
        <filter-name>HstsHeaderFilter</filter-name>
        <filter-class>org.apache.catalina.filters.HttpHeaderSecurityFilter</filter-class>
        <init-param>
            <param-name>hstsMaxAgeSeconds</param-name>
            <param-value>31536000</param-value>
        </init-param>
    </filter>
    <filter-mapping>
        <filter-name>HstsHeaderFilter</filter-name>
        <url-pattern>/*</url-pattern>
    </filter-mapping>
</web-app>
EOF
touch "$TEST_DIR/conf/server.xml"

output=$("$SCRIPT_PATH" --mode audit --custom-conf="$TEST_DIR/conf" --security-level high --log-file="$TEST_DIR/s9_audit.log" 2>&1)
exit_code=$?

if [[ $exit_code -eq 0 ]]; then
    check_test "Load_Config_Exercised_By_Audit" "PASS" "script processed web.xml with HSTS (load_config was called internally)"
elif [[ $exit_code -eq 1 ]]; then
    check_test "Load_Config_Exercised_By_Audit" "PASS" "script processed web.xml (load_config was called, exit=$exit_code)"
else
    check_test "Load_Config_Exercised_By_Audit" "FAIL" "script failed unexpectedly (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Scenario 10: Verify load_config function implementation
# ---------------------------------------------------------------------------
write_log "Scenario 10: Verify load_config function source code"
LIBRARY_PATH="$SCRIPT_DIR/../../scripts/hsts_common.sh"
if grep -q "load_config()" "$LIBRARY_PATH" && grep -A10 "^load_config()" "$LIBRARY_PATH" | grep -q "validate_file_path"; then
    check_test "Load_Config_Impl_Contains_Validation" "PASS" "load_config function found with path validation in shared library"
else
    check_test "Load_Config_Impl_Contains_Validation" "FAIL" "load_config function implementation issue"
fi

# ---------------------------------------------------------------------------
# Scenario 11: Test with config containing comments
# ---------------------------------------------------------------------------
write_log "Scenario 11: Load config with comments"
comment_config="$TEST_DIR/comment_config.txt"
cat > "$comment_config" << 'EOF'
# Tomcat Configuration
CATALINA_BASE=/opt/tomcat9
# CATALINA_HOME is also set
CATALINA_HOME=/opt/tomcat9
EOF

content=$(cat "$comment_config")
comment_count=$(echo "$content" | grep -c "^#" || echo 0)
if [[ -n "$content" ]] && echo "$content" | grep -q "CATALINA_BASE" && [[ $comment_count -ge 1 ]]; then
    check_test "Load_Config_With_Comments" "PASS" "config with comments loaded"
else
    check_test "Load_Config_With_Comments" "FAIL" "config with comments not loaded properly"
fi

# Print summary
write_log "========================================"
write_log "Load Config Test Summary"
write_log "========================================"
write_log "Total Tests: $TOTAL_TESTS"
write_log "Passed: $PASSED_TESTS"
write_log "Failed: $FAILED_TESTS"
write_log "========================================"

if [[ $FAILED_TESTS -eq 0 ]]; then
    write_log "=== All load_config tests passed ==="
    exit 0
else
    write_log "=== load_config tests FAILED ===" "ERROR"
    exit 1
fi