#!/bin/bash

# test_inline_args.sh
# Tests inline argument forms (--opt=value) for UpdateTomcatHstsUnix.sh
# These complement the existing spaced-form tests (--opt value)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="$SCRIPT_DIR/../../src/unix/UpdateTomcatHstsUnix.sh"
LOG_FILE="$SCRIPT_DIR/InlineArgsTest.log"
TEST_DIR="$SCRIPT_DIR/InlineArgsTest"

TOTAL_TESTS=0
PASSED_TESTS=0
FAILED_TESTS=0

write_log() {
    local message="$1"
    local level="${2:-INFO}"
    local log_message="[$(date '+%Y-%m-%d %H:%M:%S')] [$level] $message"
    echo "$log_message" >> "$LOG_FILE"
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

# Verify a file is well-formed XML (xmllint if available, fallback grep)
xml_ok() {
    local file="$1"
    if command -v xmllint >/dev/null 2>&1; then
        xmllint --noout "$file" >/dev/null 2>&1
    else
        head -n 1 "$file" | grep -q "<?xml"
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

# Create a basic web.xml for testing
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

write_log "Starting inline argument form tests..."

# Create /tmp/hsts_test/conf for testing inline argument forms
mkdir -p /tmp/hsts_test/conf
touch /tmp/hsts_test/conf/server.xml

# Create a basic web.xml for testing
cat > /tmp/hsts_test/conf/web.xml << 'EOF'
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

# ---------------------------------------------------------------------------
# Scenario 1: Inline --custom-conf form
# ---------------------------------------------------------------------------
write_log "Scenario 1: Inline --custom-conf form (--custom-conf=/path)"
output=$("$SCRIPT_PATH" --mode audit --custom-conf=/tmp/hsts_test/conf --log-file="$TEST_DIR/s1.log" 2>&1)
exit_code=$?
if [[ $exit_code -eq 0 ]] || [[ $exit_code -eq 1 ]]; then
    # Exit 0 = compliant, Exit 1 = non-compliant, both are valid results
    check_test "Inline_Custom_Conf" "PASS" "Inline --custom-conf form executed (exit=$exit_code)"
else
    check_test "Inline_Custom_Conf" "FAIL" "Inline --custom-conf failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Scenario 2: Inline --security-level form
# ---------------------------------------------------------------------------
write_log "Scenario 2: Inline --security-level form (--security-level=high)"
output=$("$SCRIPT_PATH" --mode audit --custom-conf=/tmp/hsts_test/conf --security-level=high --log-file="$TEST_DIR/s2.log" 2>&1)
exit_code=$?
if [[ $exit_code -eq 0 ]] || [[ $exit_code -eq 1 ]]; then
    check_test "Inline_Security_Level" "PASS" "Inline --security-level form executed (exit=$exit_code)"
else
    check_test "Inline_Security_Level" "FAIL" "Inline --security-level failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Scenario 3: Inline --log-file form
# ---------------------------------------------------------------------------
write_log "Scenario 3: Inline --log-file form (--log-file=/tmp/test.log)"
output=$("$SCRIPT_PATH" --mode audit --custom-conf=/tmp/hsts_test/conf --log-file="$TEST_DIR/test_inline.log" 2>&1)
exit_code=$?
if [[ $exit_code -eq 0 ]] || [[ $exit_code -eq 1 ]]; then
    # Check that the log file was created at the specified path
    if [[ -f "$TEST_DIR/test_inline.log" ]]; then
        check_test "Inline_Log_File" "PASS" "Inline --log-file created at specified path"
    else
        check_test "Inline_Log_File" "FAIL" "Inline --log-file not created"
    fi
else
    check_test "Inline_Log_File" "FAIL" "Inline --log-file failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Scenario 4: Inline --custom-paths-file form
# ---------------------------------------------------------------------------
write_log "Scenario 4: Inline --custom-paths-file form (--custom-paths-file=/tmp/paths.txt)"
# Create a custom paths file
echo "/tmp/hsts_test/conf" > "$TEST_DIR/paths_test.txt"
output=$("$SCRIPT_PATH" --mode audit --custom-paths-file="$TEST_DIR/paths_test.txt" --log-file="$TEST_DIR/s4.log" 2>&1)
exit_code=$?
if [[ $exit_code -eq 0 ]] || [[ $exit_code -eq 1 ]]; then
    check_test "Inline_Custom_Paths_File" "PASS" "Inline --custom-paths-file form executed (exit=$exit_code)"
else
    check_test "Inline_Custom_Paths_File" "FAIL" "Inline --custom-paths-file failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Scenario 5: Inline --report-file form
# ---------------------------------------------------------------------------
write_log "Scenario 5: Inline --report-file form (--report-file=/tmp/hsts_inline_report.json)"
output=$("$SCRIPT_PATH" --mode audit --custom-conf=/tmp/hsts_test/conf --report-file="$TEST_DIR/s5_report.json" --json 2>&1)
exit_code=$?
if [[ $exit_code -eq 0 ]] || [[ $exit_code -eq 1 ]]; then
    # Check that the report file was created
    if [[ -f "$TEST_DIR/s5_report.json" ]]; then
        check_test "Inline_Report_File" "PASS" "Inline --report-file created at specified path"
    else
        check_test "Inline_Report_File" "FAIL" "Inline --report-file not created"
    fi
else
    check_test "Inline_Report_File" "FAIL" "Inline --report-file failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Scenario 6: Mixed inline and spaced forms
# ---------------------------------------------------------------------------
write_log "Scenario 6: Mixed inline and spaced forms"
output=$("$SCRIPT_PATH" --mode audit --custom-conf=/tmp/hsts_test/conf --security-level high --log-file "$TEST_DIR/s6.log" --json 2>&1)
exit_code=$?
if [[ $exit_code -eq 0 ]] || [[ $exit_code -eq 1 ]]; then
    check_test "Mixed_Forms" "PASS" "Mixed inline/spaced forms executed (exit=$exit_code)"
else
    check_test "Mixed_Forms" "FAIL" "Mixed forms failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Scenario 7: All inline forms combined in configure mode (dry-run)
# ---------------------------------------------------------------------------
write_log "Scenario 7: All inline forms combined in configure mode (dry-run)"
output=$("$SCRIPT_PATH" --mode configure --custom-conf=/tmp/hsts_test/conf --security-level=veryhigh --log-file="$TEST_DIR/s7.log" --report-file="$TEST_DIR/s7_report.json" --json --dry-run 2>&1)
exit_code=$?
if [[ $exit_code -eq 0 ]]; then
    check_test "All_Inline_Forms" "PASS" "All inline forms combined executed (exit=$exit_code)"
else
    check_test "All_Inline_Forms" "FAIL" "All inline forms combined failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Scenario 8: Inline --mode form (if applicable)
# Note: --mode uses spaced form in current implementation
# ---------------------------------------------------------------------------
write_log "Scenario 8: Verify --mode uses spaced form (standard behavior)"
output=$("$SCRIPT_PATH" --mode audit --custom-conf=/tmp/hsts_test/conf --log-file="$TEST_DIR/s8.log" 2>&1)
exit_code=$?
if [[ $exit_code -eq 0 ]] || [[ $exit_code -eq 1 ]]; then
    check_test "Mode_Spaced_Form" "PASS" "--mode spaced form works (exit=$exit_code)"
else
    check_test "Mode_Spaced_Form" "FAIL" "--mode spaced form failed (exit=$exit_code)"
fi

# ---------------------------------------------------------------------------
# Scenario 9: All security levels with inline forms
# ---------------------------------------------------------------------------
for level in basic high veryhigh maximum; do
    write_log "Scenario 9.$level: Inline --security-level=$level"
    output=$("$SCRIPT_PATH" --mode audit --custom-conf=/tmp/hsts_test/conf --security-level=$level --log-file="$TEST_DIR/s9_${level}.log" 2>&1)
    exit_code=$?
    if [[ $exit_code -eq 0 ]] || [[ $exit_code -eq 1 ]]; then
        check_test "Inline_Security_Level_$level" "PASS" "Inline --security-level=$level executed (exit=$exit_code)"
    else
        check_test "Inline_Security_Level_$level" "FAIL" "Inline --security-level=$level failed (exit=$exit_code)"
    fi
done

# ---------------------------------------------------------------------------
# Scenario 10: Verify --non-interactive inline form
# ---------------------------------------------------------------------------
write_log "Scenario 10: Inline --non-interactive form"
output=$("$SCRIPT_PATH" --mode configure --custom-conf=/tmp/hsts_test/conf --security-level=high --non-interactive --log-file="$TEST_DIR/s10.log" 2>&1)
exit_code=$?
if [[ $exit_code -eq 0 ]]; then
    check_test "Inline_Non_Interactive" "PASS" "Inline --non-interactive executed (exit=$exit_code)"
else
    check_test "Inline_Non_Interactive" "FAIL" "Inline --non-interactive failed (exit=$exit_code)"
fi

# Print summary
write_log "========================================"
write_log "Inline Args Test Summary"
write_log "========================================"
write_log "Total Tests: $TOTAL_TESTS"
write_log "Passed: $PASSED_TESTS"
write_log "Failed: $FAILED_TESTS"
write_log "========================================"

if [[ $FAILED_TESTS -eq 0 ]]; then
    write_log "=== All inline argument tests passed ==="
    exit 0
else
    write_log "=== Inline argument tests FAILED ===" "ERROR"
    exit 1
fi