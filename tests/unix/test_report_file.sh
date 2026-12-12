#!/bin/bash

# test_report_file.sh
# Tests --report-file flag output validation for UpdateTomcatHstsUnix.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="$SCRIPT_DIR/../../src/unix/UpdateTomcatHstsUnix.sh"
LOG_FILE="$SCRIPT_DIR/ReportFileTest.log"
TEST_DIR="$SCRIPT_DIR/ReportFileTest"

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

if [[ ! -f "$SCRIPT_PATH" ]]; then
    write_log "ERROR: UpdateTomcatHstsUnix.sh not found at $SCRIPT_PATH" "ERROR"
    exit 1
fi

chmod +x "$SCRIPT_PATH"
rm -rf "$TEST_DIR"
mkdir -p "$TEST_DIR/conf"
touch "$TEST_DIR/conf/server.xml"

# Create a compliant web.xml for consistent testing
cat > "$TEST_DIR/conf/web.xml" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app version="4.0">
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

write_log "Starting --report-file tests..."

# ---------------------------------------------------------------------------
# Scenario 1: --report-file with --json, verify file content matches stdout
# ---------------------------------------------------------------------------
write_log "Scenario 1: --report-file output matches --json stdout output"
json_output=$("$SCRIPT_PATH" --mode audit --custom-conf="$TEST_DIR/conf" --json --log-file="$TEST_DIR/json_stdout.log" 2>/dev/null || true)
report_output=$("$SCRIPT_PATH" --mode audit --custom-conf="$TEST_DIR/conf" --report-file="$TEST_DIR/report_test.json" --json --log-file="$TEST_DIR/report_stderr.log" 2>/dev/null || true)

json_bare=$(echo "$json_output" | python3 -c "
import json, sys
data = json.load(sys.stdin)
data.pop('timestamp', None)
data.pop('hostname', None)
data.pop('tested_at', None)
print(json.dumps(data, sort_keys=True))
" 2>/dev/null || echo "PARSE_ERROR")

report_bare=$(echo "$report_output" | python3 -c "
import json, sys
data = json.load(sys.stdin)
data.pop('timestamp', None)
data.pop('hostname', None)
data.pop('tested_at', None)
print(json.dumps(data, sort_keys=True))
" 2>/dev/null || echo "PARSE_ERROR")

if [[ "$json_bare" == "$report_bare" ]]; then
    check_test "Report_Matches_Stdout" "PASS" "Report file content matches --json stdout output"
else
    check_test "Report_Matches_Stdout" "FAIL" "Report file content differs from --json stdout"
fi

# ---------------------------------------------------------------------------
# Scenario 2: --report-file creates valid JSON
# ---------------------------------------------------------------------------
write_log "Scenario 2: --report-file creates valid JSON structure"
python3_result=$(python3 -c "
import json, sys
data = json.load(open('$TEST_DIR/report_test.json'))
assert 'summary' in data, 'missing summary'
assert 'files' in data, 'missing files'
assert isinstance(data['files'], list) and len(data['files']) >= 1, 'files must be a non-empty list'
for f in data['files']:
    assert 'file' in f and 'status' in f and 'details' in f, 'file entry missing keys'
assert 'security_level' in data, 'missing security_level'
sys.exit(0)
" 2>&1)
if [[ $? -eq 0 ]]; then
    check_test "Report_Valid_JSON" "PASS" "Report file is valid JSON with required structure"
else
    check_test "Report_Valid_JSON" "FAIL" "Report file is not valid JSON or missing required keys: $python3_result"
fi

# ---------------------------------------------------------------------------
# Scenario 3: --report-file with non-compliant config
# ---------------------------------------------------------------------------
write_log "Scenario 3: --report-file with non-compliant config"
# Temporarily replace the compliant web.xml with a non-compliant one
cp "$TEST_DIR/conf/web.xml" "$TEST_DIR/conf/web.xml.bak"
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

# Run with the non-compliant config
"$SCRIPT_PATH" --mode audit --custom-conf="$TEST_DIR/conf" --report-file="$TEST_DIR/report_nc.json" --json --log-file="$TEST_DIR/report_nc.log" 2>/dev/null || true

# Check that report file exists and has content
if [[ -f "$TEST_DIR/report_nc.json" ]] && [[ -s "$TEST_DIR/report_nc.json" ]]; then
    python3_result=$(python3 -c "
import json, sys
data = json.load(open('$TEST_DIR/report_nc.json'))
assert data.get('overall_status') == 'FAILURE', f'expected FAILURE status, got {data.get(\"overall_status\")}'
sys.exit(0)
" 2>&1)
    if [[ $? -eq 0 ]]; then
        check_test "Report_Non_Compliant" "PASS" "Report correctly shows FAILURE for non-compliant config"
    else
        check_test "Report_Non_Compliant" "FAIL" "Report does not show FAILURE status for non-compliant config: $python3_result"
    fi
else
    check_test "Report_Non_Compliant" "FAIL" "Report file not created or empty"
fi

# Restore the original compliant web.xml
cp "$TEST_DIR/conf/web.xml.bak" "$TEST_DIR/conf/web.xml"
rm "$TEST_DIR/conf/web.xml.bak"

# ---------------------------------------------------------------------------
# Scenario 4: --report-file with multiple custom paths
# ---------------------------------------------------------------------------
write_log "Scenario 4: --report-file with multiple custom paths"
mkdir -p "$TEST_DIR/conf2"
touch "$TEST_DIR/conf2/server.xml"
cat > "$TEST_DIR/conf2/web.xml" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<web-app version="4.0"></web-app>
EOF

report_multi="$TEST_DIR/report_multi.json"
"$SCRIPT_PATH" --mode audit --custom-conf="$TEST_DIR/conf" --custom-conf="$TEST_DIR/conf2" --report-file="$report_multi" --json --log-file="$TEST_DIR/json_multi.log" 2>/dev/null || true

# Check that report has multiple files entries
file_count=$(python3 -c "
import json, sys
data = json.load(open('$report_multi'))
print(len(data.get('files', [])))
" 2>/dev/null || echo "0")

if [[ "$file_count" -ge 2 ]]; then
    check_test "Report_Multi_Paths" "PASS" "Report includes entries for multiple custom paths ($file_count files)"
else
    check_test "Report_Multi_Paths" "FAIL" "Report only includes $file_count file(s), expected >= 2"
fi

# ---------------------------------------------------------------------------
# Scenario 5: Verify report contains correct security_level
# ---------------------------------------------------------------------------
write_log "Scenario 5: Verify report security_level field"
security_level_check=$(python3 -c "
import json, sys
data = json.load(open('$TEST_DIR/report_test.json'))
assert data.get('security_level') == 'high', f'expected security_level=high, got {data.get(\"security_level\")}'
sys.exit(0)
" 2>&1)
if [[ $? -eq 0 ]]; then
    check_test "Report_Security_Level" "PASS" "Report contains correct security_level field"
else
    check_test "Report_Security_Level" "FAIL" "Report security_level incorrect: $security_level_check"
fi

# ---------------------------------------------------------------------------
# Scenario 6: Verify report summary fields
# ---------------------------------------------------------------------------
write_log "Scenario 6: Verify report summary contains expected fields"
summary_check=$(python3 -c "
import json, sys
data = json.load(open('$TEST_DIR/report_test.json'))
summary = data.get('summary', {})
assert 'compliant' in summary, 'missing compliant in summary'
assert 'non_compliant' in summary, 'missing non_compliant in summary'
assert 'not_configured' in summary, 'missing not_configured in summary'
sys.exit(0)
" 2>&1)
if [[ $? -eq 0 ]]; then
    check_test "Report_Summary_Fields" "PASS" "Report summary contains all expected fields"
else
    check_test "Report_Summary_Fields" "FAIL" "Report summary missing fields: $summary_check"
fi

# Print summary
write_log "========================================"
write_log "--report-file Test Summary"
write_log "========================================"
write_log "Total Tests: $TOTAL_TESTS"
write_log "Passed: $PASSED_TESTS"
write_log "Failed: $FAILED_TESTS"
write_log "========================================"

if [[ $FAILED_TESTS -eq 0 ]]; then
    write_log "=== All --report-file tests passed ==="
    exit 0
else
    write_log "=== --report-file tests FAILED ===" "ERROR"
    exit 1
fi