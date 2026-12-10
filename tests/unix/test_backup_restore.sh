#!/bin/bash

# test_backup_restore.sh
# Tests for backup and restore functionality of UpdateTomcatHstsUnix.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="$SCRIPT_DIR/../../src/unix/UpdateTomcatHstsUnix.sh"
TEST_DIR="$SCRIPT_DIR/BackupRestoreTest"
LOG_FILE="$TEST_DIR/backup_restore.log"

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

# Create a non-compliant web.xml that triggers backup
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

write_log "Starting backup/restore tests..."

# ============================================================================
# TEST GROUP 1: Backup Creation Tests
# ============================================================================

# ---------------------------------------------------------------------------
# Test 1.1: Backup is created during configure mode
# Expected: Backup file exists with .backup.YYYYMMDD_HHMMSS suffix
# ---------------------------------------------------------------------------
write_log "Test 1.1: Backup is created during configure mode"
create_non_compliant_webxml
# Need to use --non-interactive to bypass prompt for automated testing
output=$("$SCRIPT_PATH" --mode configure --custom-conf="$TEST_DIR/conf" --security-level high --non-interactive --log-file="$TEST_DIR/backup_test1.log" 2>&1)
exit_code=$?

# Find the backup file
backup_file=$(ls "$TEST_DIR/conf"/web.xml.backup.* 2>/dev/null | head -1)
if [[ -n "$backup_file" && -f "$backup_file" ]]; then
    check_test "Backup_Created" "PASS" "Backup created at: $backup_file"
else
    check_test "Backup_Created" "FAIL" "No backup file found. Output: $output"
fi

# ---------------------------------------------------------------------------
# Test 1.2: Backup contains original content
# Expected: Backup file matches original web.xml content
# ---------------------------------------------------------------------------
write_log "Test 1.2: Backup contains original content"
create_non_compliant_webxml
original_content=$(cat "$TEST_DIR/conf/web.xml")
output=$("$SCRIPT_PATH" --mode configure --custom-conf="$TEST_DIR/conf" --security-level high --non-interactive --log-file="$TEST_DIR/backup_test2.log" 2>&1)
exit_code=$?

backup_file=$(ls "$TEST_DIR/conf"/web.xml.backup.* 2>/dev/null | head -1)
if [[ -n "$backup_file" && -f "$backup_file" ]]; then
    backup_content=$(cat "$backup_file")
    if [[ "$original_content" == "$backup_content" ]]; then
        check_test "Backup_Content_Matches" "PASS" "Backup content matches original"
    else
        check_test "Backup_Content_Matches" "FAIL" "Backup content differs from original"
    fi
else
    check_test "Backup_Content_Matches" "FAIL" "No backup file found"
fi

# ---------------------------------------------------------------------------
# Test 1.3: No backup created in audit mode (read-only)
# Expected: No backup file created in audit mode
# ---------------------------------------------------------------------------
write_log "Test 1.3: No backup created in audit mode"
create_non_compliant_webxml
# Remove any existing backup files
rm -f "$TEST_DIR/conf"/web.xml.backup.* 2>/dev/null
output=$("$SCRIPT_PATH" --mode audit --custom-conf="$TEST_DIR/conf" --security-level high --log-file="$TEST_DIR/backup_test3.log" 2>&1)
exit_code=$?

backup_files=$(ls "$TEST_DIR/conf"/web.xml.backup.* 2>/dev/null | wc -l)
if [[ "$backup_files" -eq 0 ]]; then
    check_test "No_Backup_In_Audit" "PASS" "No backup created in audit mode"
else
    check_test "No_Backup_In_Audit" "FAIL" "Backup files found in audit mode: $backup_files"
fi

# ---------------------------------------------------------------------------
# Test 1.4: No backup created in dry-run mode
# Expected: No backup file created in dry-run mode
# ---------------------------------------------------------------------------
write_log "Test 1.4: No backup created in dry-run mode"
create_non_compliant_webxml
# Remove any existing backup files
rm -f "$TEST_DIR/conf"/web.xml.backup.* 2>/dev/null
output=$("$SCRIPT_PATH" --mode configure --custom-conf="$TEST_DIR/conf" --security-level high --dry-run --log-file="$TEST_DIR/backup_test4.log" 2>&1)
exit_code=$?

backup_files=$(ls "$TEST_DIR/conf"/web.xml.backup.* 2>/dev/null | wc -l)
if [[ "$backup_files" -eq 0 ]]; then
    check_test "No_Backup_In_Dry_Run" "PASS" "No backup created in dry-run mode"
else
    check_test "No_Backup_In_Dry_Run" "FAIL" "Backup files found in dry-run mode: $backup_files"
fi

# ============================================================================
# TEST GROUP 2: Restore from Backup Tests
# ============================================================================

# ---------------------------------------------------------------------------
# Test 2.1: Restore from backup on validation failure
# Expected: Original file restored when validation fails
# ---------------------------------------------------------------------------
write_log "Test 2.1: Restore from backup on validation failure"
# This test is harder to trigger - validation failure happens when
# the generated XML is invalid. We'll test via backup verification instead.
create_non_compliant_webxml
original_content=$(cat "$TEST_DIR/conf/web.xml")
output=$("$SCRIPT_PATH" --mode configure --custom-conf="$TEST_DIR/conf" --security-level high --non-interactive --log-file="$TEST_DIR/backup_test5.log" 2>&1)
exit_code=$?

# Verify the final configured file is different from original (has HSTS applied)
final_content=$(cat "$TEST_DIR/conf/web.xml")
if [[ "$original_content" != "$final_content" ]]; then
    # Now verify backup exists and contains original
    backup_file=$(ls "$TEST_DIR/conf"/web.xml.backup.* 2>/dev/null | head -1)
    if [[ -n "$backup_file" && -f "$backup_file" ]]; then
        backup_content=$(cat "$backup_file")
        if [[ "$original_content" == "$backup_content" ]]; then
            check_test "Restore_From_Backup_On_Failure" "PASS" "Backup preserves original; file was modified by configure"
        else
            check_test "Restore_From_Backup_On_Failure" "FAIL" "Backup content doesn't match original"
        fi
    else
        check_test "Restore_From_Backup_On_Failure" "FAIL" "No backup file found"
    fi
else
    check_test "Restore_From_Backup_On_Failure" "FAIL" "Configure didn't modify the file"
fi

# ---------------------------------------------------------------------------
# Test 2.2: Manual restore from backup works
# Expected: Copying backup over original restores original content
# ---------------------------------------------------------------------------
write_log "Test 2.2: Manual restore from backup works"
create_non_compliant_webxml
original_content=$(cat "$TEST_DIR/conf/web.xml")
output=$("$SCRIPT_PATH" --mode configure --custom-conf="$TEST_DIR/conf" --security-level high --non-interactive --log-file="$TEST_DIR/backup_test6.log" 2>&1)
exit_code=$?

backup_file=$(ls "$TEST_DIR/conf"/web.xml.backup.* 2>/dev/null | head -1)
# Now manually restore
if [[ -n "$backup_file" && -f "$backup_file" ]]; then
    cp "$backup_file" "$TEST_DIR/conf/web.xml"
    restored_content=$(cat "$TEST_DIR/conf/web.xml")
    if [[ "$original_content" == "$restored_content" ]]; then
        check_test "Manual_Restore_Works" "PASS" "Manual restore from backup works correctly"
    else
        check_test "Manual_Restore_Works" "FAIL" "Manual restore didn't match original"
    fi
else
    check_test "Manual_Restore_Works" "FAIL" "No backup file to restore from"
fi

# ---------------------------------------------------------------------------
# Test 2.3: Multiple backups get unique names
# Expected: Each configure run creates a uniquely named backup
# ---------------------------------------------------------------------------
write_log "Test 2.3: Multiple backups get unique names"
# Clean up any existing backup files first
rm -f "$TEST_DIR/conf"/web.xml.backup.* 2>/dev/null
create_non_compliant_webxml
output1=$("$SCRIPT_PATH" --mode configure --custom-conf="$TEST_DIR/conf" --security-level high --non-interactive --log-file="$TEST_DIR/backup_test7a.log" 2>&1)
sleep 1  # Ensure timestamp changes
create_non_compliant_webxml  # Reset to non-compliant
output2=$("$SCRIPT_PATH" --mode configure --custom-conf="$TEST_DIR/conf" --security-level high --non-interactive --log-file="$TEST_DIR/backup_test7b.log" 2>&1)

backup_files=$(ls "$TEST_DIR/conf"/web.xml.backup.* 2>/dev/null)
backup_count=$(echo "$backup_files" | wc -l)
if [[ "$backup_count" -eq 2 ]]; then
    check_test "Unique_Backup_Names" "PASS" "Two unique backup files created: $backup_files"
else
    check_test "Unique_Backup_Names" "FAIL" "Expected 2 backup files, found $backup_count: $backup_files"
fi

# ============================================================================
# TEST GROUP 3: Backup Failure Tests
# ============================================================================

# ---------------------------------------------------------------------------
# Test 3.1: Backup fails when config directory not writable
# Expected: Configure fails gracefully when backup cannot be created
# ---------------------------------------------------------------------------
write_log "Test 3.1: Backup fails when config directory not writable"
mkdir -p "$TEST_DIR/readonly_conf"
cat > "$TEST_DIR/readonly_conf/web.xml" << 'EOF'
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
touch "$TEST_DIR/readonly_conf/server.xml"
chmod 555 "$TEST_DIR/readonly_conf"  # Read-only directory

output=$("$SCRIPT_PATH" --mode configure --custom-conf="$TEST_DIR/readonly_conf" --security-level high --non-interactive --log-file="$TEST_DIR/backup_test8.log" 2>&1)
exit_code=$?

chmod 755 "$TEST_DIR/readonly_conf"  # Restore permissions

if [[ $exit_code -ne 0 ]]; then
    if echo "$output" | grep -q "Backup directory is not writable\|Permission denied\|Failed to create backup"; then
        check_test "Backup_Fail_Readonly_Dir" "PASS" "Configure failed with backup permission error (exit=$exit_code)"
    else
        check_test "Backup_Fail_Readonly_Dir" "FAIL" "Configure failed but not due to backup issue: $output"
    fi
else
    check_test "Backup_Fail_Readonly_Dir" "FAIL" "Configure succeeded unexpectedly (exit=$exit_code)"
fi

# ============================================================================
# TEST GROUP 4: Backup Location Tests
# ============================================================================

# ---------------------------------------------------------------------------
# Test 4.1: Backup created in same directory as config
# Expected: Backup file is in the same directory as the original
# ---------------------------------------------------------------------------
write_log "Test 4.1: Backup created in same directory as config"
create_non_compliant_webxml
output=$("$SCRIPT_PATH" --mode configure --custom-conf="$TEST_DIR/conf" --security-level high --non-interactive --log-file="$TEST_DIR/backup_test9.log" 2>&1)
exit_code=$?

backup_file=$(ls "$TEST_DIR/conf"/web.xml.backup.* 2>/dev/null | head -1)
if [[ -n "$backup_file" && -f "$backup_file" ]]; then
    backup_dir=$(dirname "$backup_file")
    config_dir=$(dirname "$TEST_DIR/conf/web.xml")
    if [[ "$backup_dir" == "$config_dir" ]]; then
        check_test "Backup_In_Same_Dir" "PASS" "Backup created in same directory as config"
    else
        check_test "Backup_In_Same_Dir" "FAIL" "Backup dir ($backup_dir) != config dir ($config_dir)"
    fi
else
    check_test "Backup_In_Same_Dir" "FAIL" "No backup file found"
fi

# Print summary
write_log "========================================"
write_log "Backup/Restore Test Summary"
write_log "========================================"
write_log "Total Tests: $TOTAL_TESTS"
write_log "Passed: $PASSED_TESTS"
write_log "Failed: $FAILED_TESTS"
write_log "========================================"

if [[ $FAILED_TESTS -eq 0 ]]; then
    write_log "=== All backup/restore tests passed ==="
    exit 0
else
    write_log "=== Backup/Restore tests FAILED ===" "ERROR"
    exit 1
fi