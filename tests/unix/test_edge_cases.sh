#!/bin/bash

# test_edge_cases.sh
# Edge-case tests for UpdateTomcatHstsUnix.sh
# Covers scenarios not exercised by test_hsts_unix.sh:
#   - Orphaned filter-mapping removal during configure
#   - Preservation of non-HSTS filters and their mappings
#   - Path traversal protection
#   - Multiple custom-conf paths with deduplication
#   - JSON report structure (per-file details)
#   - Malformed / empty configuration handling
#   - Security-level propagation into reports

# Don't use set -e as we need to catch command failures

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="$SCRIPT_DIR/../../src/unix/UpdateTomcatHstsUnix.sh"
LOG_FILE="$SCRIPT_DIR/EdgeCasesTest.log"
TEST_DIR="$SCRIPT_DIR/EdgeCasesTest"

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

write_log "Starting edge-case tests..."

# ---------------------------------------------------------------------------
# Scenario 1: Orphaned filter-mapping removal during configure
# An HSTS filter and its mapping must BOTH be removed; non-HSTS filters and
# their mappings must be preserved.
# ---------------------------------------------------------------------------
write_log "Scenario 1: HSTS filter + mapping removal, non-HSTS preserved"
cat > "$TEST_DIR/conf/web.xml" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app version="4.0">
    <filter>
        <filter-name>OldHstsFilter</filter-name>
        <filter-class>org.apache.catalina.filters.HttpHeaderSecurityFilter</filter-class>
        <init-param>
            <param-name>hstsMaxAgeSeconds</param-name>
            <param-value>86400</param-value>
        </init-param>
    </filter>
    <filter-mapping>
        <filter-name>OldHstsFilter</filter-name>
        <url-pattern>/*</url-pattern>
    </filter-mapping>
    <filter>
        <filter-name>KeepMeFilter</filter-name>
        <filter-class>com.example.SomeOtherFilter</filter-class>
    </filter>
    <filter-mapping>
        <filter-name>KeepMeFilter</filter-name>
        <url-pattern>/*</url-pattern>
    </filter-mapping>
</web-app>
EOF

"$SCRIPT_PATH" --mode configure --security-level high --custom-conf="$TEST_DIR/conf" --log-file="$TEST_DIR/s1.log" >/dev/null 2>&1
s1_exit=$?

if [[ $s1_exit -eq 0 ]] \
   && ! grep -q "OldHstsFilter" "$TEST_DIR/conf/web.xml" \
   && grep -q "KeepMeFilter" "$TEST_DIR/conf/web.xml" \
   && grep -q "hstsMaxAgeSeconds" "$TEST_DIR/conf/web.xml" \
   && xml_ok "$TEST_DIR/conf/web.xml"; then
    check_test "Orphaned_Mapping_Removal" "PASS"
else
    check_test "Orphaned_Mapping_Removal" "FAIL" "exit=$s1_exit; OldHstsFilter remnants or KeepMeFilter lost"
fi

# Non-HSTS filter mapping must still be present (paired with its filter)
keep_filters=$(grep -c "KeepMeFilter" "$TEST_DIR/conf/web.xml" || true)
if [[ "$keep_filters" -ge 2 ]]; then
    check_test "NonHSTS_Filter_Preserved" "PASS"
else
    check_test "NonHSTS_Filter_Preserved" "FAIL" "KeepMeFilter occurrences: $keep_filters (expected >= 2)"
fi

# ---------------------------------------------------------------------------
# Scenario 2: Path traversal rejected
# ---------------------------------------------------------------------------
write_log "Scenario 2: Path traversal rejection"
output=$("$SCRIPT_PATH" --mode audit --custom-conf="$TEST_DIR/conf/../conf" --log-file="$TEST_DIR/s2.log" 2>&1)
if echo "$output" | grep -q "path traversal"; then
    check_test "Path_Traversal_Rejected" "PASS"
else
    check_test "Path_Traversal_Rejected" "FAIL" "no traversal warning in output"
fi

# ---------------------------------------------------------------------------
# Scenario 3: Multiple custom-conf paths deduplicated
# ---------------------------------------------------------------------------
write_log "Scenario 3: Multiple custom-conf paths deduplicated"
mkdir -p "$TEST_DIR/conf2"
touch "$TEST_DIR/conf2/server.xml"
cat > "$TEST_DIR/conf2/web.xml" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app version="4.0">
    <display-name>Second</display-name>
</web-app>
EOF

output=$("$SCRIPT_PATH" --mode audit --custom-conf="$TEST_DIR/conf" --custom-conf="$TEST_DIR/conf" --custom-conf="$TEST_DIR/conf2" --log-file="$TEST_DIR/s3.log" 2>&1)
conf_count=$(grep -c "Found valid Tomcat configuration at custom path" "$TEST_DIR/s3.log" || true)
if [[ "$conf_count" -eq 2 ]]; then
    check_test "Custom_Conf_Deduplication" "PASS"
else
    check_test "Custom_Conf_Deduplication" "FAIL" "unique conf paths reported: $conf_count (expected 2)"
fi

# ---------------------------------------------------------------------------
# Scenario 4: JSON report contains per-file details
# ---------------------------------------------------------------------------
write_log "Scenario 4: JSON report per-file details"
json_output=$("$SCRIPT_PATH" --mode audit --custom-conf="$TEST_DIR/conf" --json --log-file="$TEST_DIR/s4.log" 2>/dev/null || true)

if echo "$json_output" | python3 -c "
import json, sys
data = json.load(sys.stdin)
assert 'summary' in data, 'missing summary'
assert 'files' in data, 'missing files'
assert isinstance(data['files'], list) and len(data['files']) >= 1, 'files must be a non-empty list'
for f in data['files']:
    assert 'file' in f and 'status' in f and 'details' in f, 'file entry missing keys'
assert 'security_level' in data, 'missing security_level'
sys.exit(0)
" 2>/dev/null; then
    check_test "JSON_Per_File_Details" "PASS"
else
    check_test "JSON_Per_File_Details" "FAIL" "JSON report missing summary/files structure"
fi

# ---------------------------------------------------------------------------
# Scenario 5: Empty configuration file handling
# ---------------------------------------------------------------------------
write_log "Scenario 5: Empty configuration file"
mkdir -p "$TEST_DIR/conf_empty"
touch "$TEST_DIR/conf_empty/server.xml"
: > "$TEST_DIR/conf_empty/web.xml"

output=$("$SCRIPT_PATH" --mode audit --custom-conf="$TEST_DIR/conf_empty" --log-file="$TEST_DIR/s5.log" 2>&1)
s5_exit=$?
if [[ $s5_exit -eq 1 ]] && echo "$output" | grep -q "empty\|not found\|No web.xml"; then
    check_test "Empty_Config_Handled" "PASS"
else
    check_test "Empty_Config_Handled" "FAIL" "exit=$s5_exit"
fi

# ---------------------------------------------------------------------------
# Scenario 6: Malformed XML rejected safely in configure mode
# ---------------------------------------------------------------------------
write_log "Scenario 6: Malformed XML safety"
mkdir -p "$TEST_DIR/conf_bad"
touch "$TEST_DIR/conf_bad/server.xml"
cat > "$TEST_DIR/conf_bad/web.xml" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app version="4.0">
    <filter>
        <filter-name>Broken
    <!-- intentionally unterminated
EOF

"$SCRIPT_PATH" --mode configure --security-level high --custom-conf="$TEST_DIR/conf_bad" --log-file="$TEST_DIR/s6.log" >/dev/null 2>&1
s6_exit=$?
# Must not silently corrupt; script should either fail or leave original intact
if [[ $s6_exit -ne 0 ]] || xml_ok "$TEST_DIR/conf_bad/web.xml"; then
    check_test "Malformed_XML_Safety" "PASS"
else
    check_test "Malformed_XML_Safety" "FAIL" "malformed file was rewritten without validation"
fi

# ---------------------------------------------------------------------------
# Scenario 7: Security level reflected in report
# ---------------------------------------------------------------------------
write_log "Scenario 7: Security level in report"
json_output=$("$SCRIPT_PATH" --mode audit --custom-conf="$TEST_DIR/conf" --security-level maximum --json --log-file="$TEST_DIR/s7.log" 2>/dev/null || true)
if echo "$json_output" | grep -q '"security_level":"maximum"'; then
    check_test "Security_Level_In_Report" "PASS"
else
    check_test "Security_Level_In_Report" "FAIL" "security_level missing or wrong"
fi

# ---------------------------------------------------------------------------
# Scenario 8: Configure is idempotent (second run is a no-op)
# ---------------------------------------------------------------------------
write_log "Scenario 8: Idempotent configure"
mkdir -p "$TEST_DIR/conf_idem"
touch "$TEST_DIR/conf_idem/server.xml"
cat > "$TEST_DIR/conf_idem/web.xml" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app version="4.0">
    <display-name>Idempotency</display-name>
</web-app>
EOF

"$SCRIPT_PATH" --mode configure --security-level high --custom-conf="$TEST_DIR/conf_idem" --log-file="$TEST_DIR/s8a.log" >/dev/null 2>&1
cp "$TEST_DIR/conf_idem/web.xml" "$TEST_DIR/conf_idem/web.xml.after1"

"$SCRIPT_PATH" --mode configure --security-level high --custom-conf="$TEST_DIR/conf_idem" --log-file="$TEST_DIR/s8b.log" >/dev/null 2>&1
s8_exit=$?

if [[ $s8_exit -eq 0 ]] && diff -q "$TEST_DIR/conf_idem/web.xml" "$TEST_DIR/conf_idem/web.xml.after1" >/dev/null 2>&1; then
    check_test "Configure_Idempotent" "PASS"
else
    check_test "Configure_Idempotent" "FAIL" "second run changed the file or failed (exit=$s8_exit)"
fi

# ---------------------------------------------------------------------------
# Scenario 9: Non-XML file gets plain header appended (configure)
# ---------------------------------------------------------------------------
write_log "Scenario 9: Non-XML config gets header"
mkdir -p "$TEST_DIR/conf_plain"
touch "$TEST_DIR/conf_plain/server.xml"
cat > "$TEST_DIR/conf_plain/custom.properties" << 'EOF'
# some legacy config
foo=bar
EOF

# Script only processes web.xml/context.xml by name; custom name should be skipped safely
output=$("$SCRIPT_PATH" --mode audit --custom-conf="$TEST_DIR/conf_plain" --log-file="$TEST_DIR/s9.log" 2>&1)
s9_exit=$?
# Audit of a conf with no web.xml should exit non-zero with a clear error
if [[ $s9_exit -ne 0 ]]; then
    check_test "No_WebXml_Handled" "PASS"
else
    check_test "No_WebXml_Handled" "FAIL" "expected failure when no web.xml exists"
fi

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
write_log "========================================"
write_log "Edge Case Test Summary"
write_log "========================================"
write_log "Total Tests: $TOTAL_TESTS"
write_log "Passed: $PASSED_TESTS"
write_log "Failed: $FAILED_TESTS"
write_log "========================================"

if [[ $FAILED_TESTS -eq 0 ]]; then
    write_log "=== All edge-case tests passed ==="
    exit 0
else
    write_log "=== Edge-case tests FAILED ===" "ERROR"
    exit 1
fi
