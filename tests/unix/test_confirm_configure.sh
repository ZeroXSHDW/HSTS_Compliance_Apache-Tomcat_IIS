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

# Create a non-compliant web.xml that triggers confirmation prompt
# This MUST be recreated on each test run because configure mode modifies the file
create_non_compliant_webxml() {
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
        <url-pattern>/*</url-pattern>
    </filter-mapping>
</web-app>
EOF
}

# Helper to run configure mode with input simulation
# Usage: run_configure_with_input "input_string"
run_configure_with_input() {
    local input="$1"
    local log_file="$2"
    create_non_compliant_webxml  # Recreate non-compliant file for each test
    echo "$input" | "$SCRIPT_PATH" --mode configure --custom-conf="$TEST_DIR/conf" --security-level high --log-file="$log_file" 2>&1
}

write_log "Starting confirm_configure prompt tests..."

# ============================================================================
# TEST GROUP 1: Interactive Prompt Response Tests (REQUIRES user input simulation)
# ============================================================================

# ---------------------------------------------------------------------------
# Test 1.1: User responds "yes" to confirmation prompt
# Expected: Return 0 (proceed), configure succeeds
# ---------------------------------------------------------------------------
write_log "Test 1.1: User responds 'yes' to confirmation prompt"
create_non_compliant_webxml
output=$(run_configure_with_input "yes" "$TEST_DIR/yes_respond.log")
exit_code=$?
if [[ $exit_code -eq 0 ]]; then
    check_test "Yes_Response_Returns_0" "PASS" "User responded 'yes' and configure succeeded (exit=$exit_code)"
else
    check_test "Yes_Response_Returns_0" "FAIL" "User responded 'yes' but configure failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Test 1.2: User responds "y" to confirmation prompt (short form)
# Expected: Return 0 (proceed), configure succeeds
# ---------------------------------------------------------------------------
write_log "Test 1.2: User responds 'y' to confirmation prompt"
create_non_compliant_webxml
output=$(run_configure_with_input "y" "$TEST_DIR/y_respond.log")
exit_code=$?
if [[ $exit_code -eq 0 ]]; then
    check_test "Y_Response_Returns_0" "PASS" "User responded 'y' and configure succeeded (exit=$exit_code)"
else
    check_test "Y_Response_Returns_0" "FAIL" "User responded 'y' but configure failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Test 1.3: User responds "no" to confirmation prompt
# Expected: Return 1 (abort), configure fails
# ---------------------------------------------------------------------------
write_log "Test 1.3: User responds 'no' to confirmation prompt"
create_non_compliant_webxml
output=$(run_configure_with_input "no" "$TEST_DIR/no_respond.log")
exit_code=$?
if [[ $exit_code -ne 0 ]]; then
    check_test "No_Response_Returns_1" "PASS" "User responded 'no' and configure was aborted (exit=$exit_code)"
else
    check_test "No_Response_Returns_1" "FAIL" "User responded 'no' but configure still succeeded (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Test 1.4: User responds "n" to confirmation prompt (short form)
# Expected: Return 1 (abort), configure fails
# ---------------------------------------------------------------------------
write_log "Test 1.4: User responds 'n' to confirmation prompt"
create_non_compliant_webxml
output=$(run_configure_with_input "n" "$TEST_DIR/n_respond.log")
exit_code=$?
if [[ $exit_code -ne 0 ]]; then
    check_test "N_Response_Returns_1" "PASS" "User responded 'n' and configure was aborted (exit=$exit_code)"
else
    check_test "N_Response_Returns_1" "FAIL" "User responded 'n' but configure still succeeded (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Test 1.5: User responds "YES" (uppercase)
# Expected: Return 0 (proceed), configure succeeds (case-insensitive)
# ---------------------------------------------------------------------------
write_log "Test 1.5: User responds 'YES' (uppercase)"
create_non_compliant_webxml
output=$(run_configure_with_input "YES" "$TEST_DIR/uppercase_yes.log")
exit_code=$?
if [[ $exit_code -eq 0 ]]; then
    check_test "Uppercase_Yes_Returns_0" "PASS" "User responded 'YES' and configure succeeded (exit=$exit_code)"
else
    check_test "Uppercase_Yes_Returns_0" "FAIL" "User responded 'YES' but configure failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Test 1.6: First response invalid, second response "yes" (reprompt logic)
# Expected: Return 0 (proceed), configure succeeds after reprompt
# ---------------------------------------------------------------------------
write_log "Test 1.6: Invalid first response, then 'yes'"
create_non_compliant_webxml
output=$(run_configure_with_input $'invalid\nyes' "$TEST_DIR/invalid_then_yes.log")
exit_code=$?
if [[ $exit_code -eq 0 ]]; then
    check_test "Invalid_Then_Yes_Returns_0" "PASS" "After invalid response, 'yes' accepted and configure succeeded (exit=$exit_code)"
else
    check_test "Invalid_Then_Yes_Returns_0" "FAIL" "After invalid response, 'yes' but configure failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Test 1.7: First response invalid, second response "no" (reprompt logic)
# Expected: Return 1 (abort), configure fails after reprompt
# ---------------------------------------------------------------------------
write_log "Test 1.7: Invalid first response, then 'no'"
create_non_compliant_webxml
output=$(run_configure_with_input $'invalid\nno' "$TEST_DIR/invalid_then_no.log")
exit_code=$?
if [[ $exit_code -ne 0 ]]; then
    check_test "Invalid_Then_No_Returns_1" "PASS" "After invalid response, 'no' accepted and configure aborted (exit=$exit_code)"
else
    check_test "Invalid_Then_No_Returns_1" "FAIL" "After invalid response, 'no' but configure still succeeded (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Test 1.8: Empty response (proceed with warning)
# Expected: Return 0 (proceed with warning), configure succeeds
# ---------------------------------------------------------------------------
write_log "Test 1.8: Empty response (proceed with warning)"
create_non_compliant_webxml
output=$(run_configure_with_input "" "$TEST_DIR/empty_respond.log")
exit_code=$?
if [[ $exit_code -eq 0 ]]; then
    check_test "Empty_Response_Returns_0" "PASS" "Empty response and configure succeeded (exit=$exit_code)"
else
    check_test "Empty_Response_Returns_0" "FAIL" "Empty response but configure failed (exit=$exit_code)"
fi

# ============================================================================
# TEST GROUP 2: Bypass Mechanism Tests
# ============================================================================

# ---------------------------------------------------------------------------
# Test 2.1: configure with --dry-run succeeds (bypasses confirmation)
# ---------------------------------------------------------------------------
write_log "Test 2.1: configure with --dry-run succeeds (bypass)"
create_non_compliant_webxml
output=$("$SCRIPT_PATH" --mode configure --custom-conf="$TEST_DIR/conf" --security-level high --dry-run --log-file="$TEST_DIR/dry_run.log" 2>&1)
exit_code=$?
if [[ $exit_code -eq 0 ]]; then
    check_test "Dry_Run_Bypass" "PASS" "configure --dry-run succeeded (exit=$exit_code)"
else
    check_test "Dry_Run_Bypass" "FAIL" "configure --dry-run failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Test 2.2: NON_INTERACTIVE=true env var bypasses confirmation
# ---------------------------------------------------------------------------
write_log "Test 2.2: NON_INTERACTIVE=true env var bypasses confirmation"
create_non_compliant_webxml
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
# Test 2.3: Audit mode (no confirmation prompt needed)
# ---------------------------------------------------------------------------
write_log "Test 2.3: Audit mode (no confirmation prompt needed)"
create_non_compliant_webxml
output=$("$SCRIPT_PATH" --mode audit --custom-conf="$TEST_DIR/conf" --security-level high --log-file="$TEST_DIR/audit.log" 2>&1)
exit_code=$?
if [[ $exit_code -eq 0 ]] || [[ $exit_code -eq 1 ]]; then
    check_test "Audit_No_Prompt_Needed" "PASS" "Audit mode executed successfully (exit=$exit_code, no prompt needed)"
else
    check_test "Audit_No_Prompt_Needed" "FAIL" "Audit mode failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Test 2.4: confirm_configure function is called in configure mode with dry-run
# ---------------------------------------------------------------------------
write_log "Test 2.4: confirm_configure function is called in configure mode (dry-run)"
create_non_compliant_webxml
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
# Test 2.5: configure mode without dry-run or NON_INTERACTIVE (normal flow)
# The confirm_configure function returns 0 in non-interactive/dry-run, so this proceeds
# ---------------------------------------------------------------------------
write_log "Test 2.5: configure mode without explicit bypass flags"
create_non_compliant_webxml
output=$("$SCRIPT_PATH" --mode configure --custom-conf="$TEST_DIR/conf" --security-level high --log-file="$TEST_DIR/configure_normal.log" 2>&1)
exit_code=$?
if [[ $exit_code -eq 0 ]]; then
    check_test "Configure_Normal_Flow" "PASS" "configure mode succeeded without explicit bypass (exit=$exit_code)"
else
    check_test "Configure_Normal_Flow" "FAIL" "configure mode failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Test 2.6: Verify confirm_configure function implementation
# ---------------------------------------------------------------------------
write_log "Test 2.6: Verify confirm_configure implementation"
if grep -q "confirm_configure()" "$SCRIPT_PATH" && grep -A50 "confirm_configure()" "$SCRIPT_PATH" | grep -q "read -p"; then
    check_test "Confirm_Configure_Impl" "PASS" "confirm_configure function found with interactive prompt"
else
    check_test "Confirm_Configure_Impl" "FAIL" "confirm_configure function implementation not as expected"
fi

# ---------------------------------------------------------------------------
# Test 2.7: configure with --non-interactive inline form
# ---------------------------------------------------------------------------
write_log "Test 2.7: configure with --non-interactive inline form"
create_non_compliant_webxml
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