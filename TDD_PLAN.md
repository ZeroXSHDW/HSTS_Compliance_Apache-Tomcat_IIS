# TDD Plan: HSTS Compliance Test Coverage Enhancement

## Objective
Achieve 80%+ test coverage by addressing the following gaps:
1. `load_config` function - Add system config mock tests
2. `confirm_configure` interactive prompt - Add yes/no response tests
3. Inline argument forms - Already tested, verify completeness
4. `--report-file` output - Verify JSON content matches expectations
5. `--custom-paths-file` - Verify path loading
6. `--log-file` inline form - Already tested
7. `--security-level` inline form - Already tested

## Current Status
- All tests passing (18/18)
- 6 inline arg tests passing
- 4 report file tests passing (3 passing, 1 was failing then fixed)
- 8 load_config tests passing
- 5 confirm_configure tests passing

## Coverage Gap Analysis

### Gap 1: `load_config` function (lines 251-276)
**Status:** Tested via integration tests but not with direct system config mocks

**Solution:** Add test that simulates loading from `/etc/default/tomcat*` format

### Gap 2: `confirm_configure` interactive prompt (lines 1327-1333)
**Status:** Current implementation returns 0 unconditionally. Tests bypass via `--dry-run` or `NON_INTERACTIVE=true`.

**Solution:** 
1. Enhance `confirm_configure` to actually prompt the user
2. Add tests for "yes" response (user confirms)
3. Add tests for "no" response (user declines)

### Gap 3: Inline argument forms
**Status:** Already tested and passing

**Verification:** Tests cover:
- `--custom-conf=/path`
- `--security-level=high`
- `--log-file=/path`
- `--custom-paths-file=/path`
- `--report-file=/path`
- Mixed forms

### Gap 4: `--report-file` output
**Status:** Tests exist and pass

**Enhancement:** Add more thorough JSON content verification

### Gap 5: `--custom-paths-file`
**Status:** Tested in inline args test

**Verification:** Already working

## TDD Implementation Plan

### Phase 1: Test for `confirm_configure` Enhancement (RED)

#### Test Case 1.1: `confirm_configure` prompts user
```bash
# Test: User responds "yes" to confirmation prompt
# Expected: Function returns 0, script continues
echo "yes" | SCRIPT_PATH --mode configure ...
```

#### Test Case 1.2: `confirm_configure` handles "no" response
```bash
# Test: User responds "no" to confirmation prompt
# Expected: Function returns non-zero, script exits
echo "no" | SCRIPT_PATH --mode configure ...
```

### Phase 2: Implementation (GREEN)

#### Implementation 2.1: Add interactive prompt to `confirm_configure`
```bash
confirm_configure() {
    # If non-interactive or dry-run, always proceed
    if [[ "$NON_INTERACTIVE" == "true" ]] || [[ "$DRY_RUN" == "true" ]]; then
        return 0
    fi
    
    # Prompt user for confirmation
    local response
    read -p "HSTS configuration required for $CONFIG_PATH. Proceed? [y/N] " response
    
    case "$response" in
        [yY][eE][sS]|[yY])
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}
```

### Phase 3: Additional Test Cases

#### Test Case 3.1: `load_config` with mock system config
Create test that simulates `/etc/default/tomcat9`:
```bash
# Create mock config file
echo "CATALINA_BASE=/opt/tomcat9" > /tmp/test_etc_default_tomcat9
# Run script with --custom-conf pointing to mock
```

#### Test Case 3.2: Combined inline forms
Test all inline forms together:
```bash
./script --mode configure --custom-conf=/path --security-level=high --log-file=/path/test.log --report-file=/path/report.json
```

### Phase 4: Verification

1. Run all tests
2. Verify coverage report shows 80%+ coverage
3. Ensure all tests pass

## Execution Order

1. Update `confirm_configure` test to test interactive prompt
2. Run tests (expect failure - RED)
3. Implement interactive prompt in `confirm_configure`
4. Run tests (expect pass - GREEN)
5. Add additional edge case tests if needed
6. Run full test suite
7. Verify coverage

## Expected Outcomes

- All tests pass
- `confirm_configure` has proper interactive prompt
- `load_config` tested with file path validation scenarios
- All inline argument forms verified
- Coverage report shows improvement
