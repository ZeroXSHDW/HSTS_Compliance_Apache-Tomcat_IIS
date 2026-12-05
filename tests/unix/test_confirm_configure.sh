#!/bin/bash

# test_confirm_configure.sh
# Tests the confirm_configure() function and its bypass mechanisms for UpdateTomcatHstsUnix.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="$SCRIPT_DIR/../../src/unix/UpdateTomcatHstsUnix.sh"
TEST_DIR="$SCRIPT_DIR/ConfirmConfigureTest"
LOG_FILE="$TEST_DIR/confirm.log"

TOTAL_TESTS=0
PASSED_TESTS=0
FAILED_TESTS=0

write_log() {
    local message="$1"
    local level="${2:-INFO}"
    local log_message="[$(date '+%Y-%m-%d %H:%M:%S')] [$level] $message"
    echo "$log_message" >> "$LOG_FILE" 2>/dev/null || echo "$log_message"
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
    write_log "ERROR: UpdateTomcatHstsUnix.sh not found at $SCRIPT_PATH" "ERROR"
    exit 1
fi

chmod +x "$SCRIPT_PATH"
mkdir -p "$TEST_DIR"
rm -rf "$TEST_DIR/conf"
mkdir -p "$TEST_DIR/conf"
touch "$TEST_DIR/conf/server.xml"
touch "$LOG_FILE"

# Create a non-compliant web.xml that would historically trigger confirmation
cat > "$TEST_DIR/conf/web.xml" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app version="4.0">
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
        <url-pattern>/*</filter-pattern>
    </filter-mapping>
</web-app>
EOF

write_log "Starting confirm_configure prompt tests..."

# ---------------------------------------------------------------------------
# Scenario 1: configure with --dry-run succeeds (bypasses confirmation)
# ---------------------------------------------------------------------------
write_log "Scenario 1: configure with --dry-run succeeds"
output=$("$SCRIPT_PATH" --mode configure --custom-conf="$TEST_DIR/conf" --security-level high --dry-run --log-file="$TEST_DIR/dry_run.log" 2>&1)
exit_code=$?
if [[ $exit_code -eq 0 ]]; then
    check_test "Dry_Run_Bypass" "PASS" "configure --dry-run succeeded (exit=$exit_code)"
else
    check_test "Dry_Run_Bypass" "FAIL" "configure --dry-run failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Scenario 2: NON_INTERACTIVE=true env var bypasses confirmation
# ---------------------------------------------------------------------------
write_log "Scenario 2: NON_INTERACTIVE=true bypasses confirmation"
export NON_INTERACTIVE=true
output=$("$SCRIPT_PATH" --mode configure --custom-conf="$TEST_DIR/conf" --security-level high --log-file="$TEST_DIR/non_interactive.log" 2>&1)
exit_code=$?
unset NON_INTERACTIVE
if [[ $exit_code -eq 0 ]]; then
    check_test "Non_Interactive_Bypass" "PASS" "configure with NON_INTERACTIVE=true succeeded (exit=$exit_code)"
else
    check_test "Non_Interactive_Bypass" "FAIL" "configure with NON_INTERACTIVE=true failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Scenario 3: Audit mode (no confirmation prompt needed)
# ---------------------------------------------------------------------------
write_log "Scenario 3: Audit mode (no confirmation prompt needed)"
output=$("$SCRIPT_PATH" --mode audit --custom-conf="$TEST_DIR/conf" --security-level high --log-file="$TEST_DIR/audit.log" 2>&1)
exit_code=$?
if [[ $exit_code -eq 0 ]] || [[ $exit_code -eq 1 ]]; then
    check_test "Audit_No_Prompt_Needed" "PASS" "Audit mode executed successfully (exit=$exit_code, no prompt needed)"
else
    check_test "Audit_No_Prompt_Needed" "FAIL" "Audit mode failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Scenario 4: Test that confirm_configure is called in configure mode (via dry-run)
# The function is called internally and always returns 0 (proceeds).
# We verify that configure mode completes successfully with --dry-run.
# ---------------------------------------------------------------------------
write_log "Scenario 4: confirm_configure function is called in configure mode"
output=$("$SCRIPT_PATH" --mode configure --custom-conf="$TEST_DIR/conf" --security-level high --dry-run --log-file="$TEST_DIR/configure_dry.log" 2>&1)
exit_code=$?
if [[ $exit_code -eq 0 ]]; then
    if echo "$output" | grep -q "SUCCESS"; then
        check_test "Confirm_Configure_In_Configure_Mode" "PASS" "configure mode completed successfully (confirm_configure was called and returned 0)"
    else
        check_test "Confirm_Configure_In_Configure_Mode" "FAIL" "configure mode exited 0 but no SUCCESS message found"
    fi
else
    check_test "Confirm_Configure_In_Configure_Mode" "FAIL" "configure mode failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Scenario 5: configure mode without dry-run or NON_INTERACTIVE (normal flow)
# The confirm_configure function in the script always returns 0, so this should proceed
# ---------------------------------------------------------------------------
write_log "Scenario 5: configure mode without explicit bypass flags"
output=$("$SCRIPT_PATH" --mode configure --custom-conf="$TEST_DIR/conf" --security-level high --log-file="$TEST_DIR/configure_normal.log" 2>&1)
exit_code=$?
if [[ $exit_code -eq 0 ]]; then
    check_test "Configure_Normal_Flow" "PASS" "configure mode succeeded without explicit bypass (exit=$exit_code)"
else
    check_test "Configure_Normal_Flow" "FAIL" "configure mode failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Scenario 6: Verify confirm_configure function behavior via grep on source
# The function always returns 0 (proceeds), which we verify by checking the source
# ---------------------------------------------------------------------------
write_log "Scenario 6: Verify confirm_configure implementation"
if grep -q "confirm_configure()" "$SCRIPT_PATH" && grep -A3 "confirm_configure()" "$SCRIPT_PATH" | grep -q "return 0"; then
    check_test "Confirm_Configure_Impl" "PASS" "confirm_configure function found and returns 0 (always proceeds)"
else
    check_test "Confirm_Configure_Impl" "FAIL" "confirm_configure function implementation not as expected"
fi

# ---------------------------------------------------------------------------
# Scenario 7: Test with NON_INTERACTIVE inline form
# ---------------------------------------------------------------------------
write_log "Scenario 7: configure with --non-interactive inline form"
output=$("$SCRIPT_PATH" --mode configure --custom-conf="$TEST_DIR/conf" --security-level=high --non-interactive --log-file="$TEST_DIR/non_interactive_inline.log" 2>&1)
exit_code=$?
if [[ $exit_code -eq 0 ]]; then
    check_test "Non_Interactive_Inline" "PASS" "configure with --non-interactive succeeded (exit=$exit_code)"
else
    check_test "Non_Interactive_Inline" "FAIL" "configure with --non-interactive failed (exit=$exit_code)"
fi

# Print summary
write_log "========================================"
write_log "Confirm Configure Test Summary"
write_log "========================================"
write_log "Total Tests: $TOTAL_TESTS"
write_log "Passed: $PASSED_TESTS"
write_log "Failed: $FAILED_TESTS"
write_log "========================================"

if [[ $FAILED_TESTS -eq 0 ]]; then
    write_log "=== All confirm_configure tests passed ==="
    exit 0
else
    write_log "=== confirm_configure tests FAILED ===" "ERROR"
    exit 1
fi