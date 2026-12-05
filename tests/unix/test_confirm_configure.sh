#!/bin/bash

# test_confirm_configure.sh
# Tests the confirm_configure() function and its bypass mechanisms for UpdateTomcatHstsUnix.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="$SCRIPT_DIR/../../src/unix/UpdateTomcatHstsUnix.sh"
TEST_DIR="$SCRIPT_DIR/ConfirmConfigureTest"

TOTAL_TESTS=0
PASSED_TESTS=0
FAILED_TESTS=0

write_log() {
    local message="$1"
    local level="${2:-INFO}"
    local log_message="[$(date '+%Y-%m-%d %H:%M:%S')] [$level] $message"
    echo "$log_message" >> "$TEST_DIR/confirm.log" 2>/dev/null || echo "$log_message"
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
rm -rf "$TEST_DIR"
mkdir -p "$TEST_DIR/conf"
touch "$TEST_DIR/conf/server.xml"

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
        <url-pattern>/*</url-pattern>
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