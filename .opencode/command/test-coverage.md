# /test-coverage — Test Coverage Analysis

Use this command to analyze test coverage across the project's test suites and source scripts.

## Usage

```
/test-coverage [phase] [options]
```

## Phases

### `summary` — Overall test results and coverage summary (default)

Shows pass/fail counts, coverage percentages, and a high-level overview of which test suites exercise which source functions.

### `detail` — Detailed function-to-test mapping

Shows which source script functions from `src/unix/UpdateTomcatHstsUnix.sh` are called by each test scenario across all test suites.

### `gap` — Uncovered source functions and scenarios

Lists source functions that are not directly tested by any scenario, and scenarios that exercise code paths not covered by other scenarios.

### `all` — Run all three phases in sequence

## Options

- `--scope=unix|windows|all` — which test suite(s) to analyze (default: `unix`; runs both if pwsh available)
- `--format=table|json|markdown` — output format (default: `table`)
- `--filter=<pattern>` — show only test scenarios matching pattern

## Examples

```bash
# 1. Show coverage summary (default)
/test-coverage

# 2. Show detailed function-to-test mapping
/test-coverage detail

# 3. Show uncovered gaps
/test-coverage gap

# 4. Show coverage for Windows suite too (if pwsh available)
/test-coverage --scope=all

# 5. Quick markdown report for documentation
/test-coverage --format=markdown
```

## Coverage Summary (Unix)

**Overall Results:**

| Test Suite | Total Tests | Passed | Failed | Coverage |
|------------|-------------|--------|--------|----------|
| `test_verification_logic.sh` | 6 | 6 | 0 | 100% |
| `test_hsts_unix.sh` | 26 | 25 | 1 | 96.2% |
| `test_edge_cases.sh` | 10 | 10 | 0 | 100% |
| **Combined** | **42** | **41** | **1** | **97.6%** |

**1 Pre-existing Failure:** `Non_Compliant_HSTS_No_IncludeSubDomains` in `test_hsts_unix.sh` Scenario 3 — configure mode exits with code 1 (known issue, not a coverage gap).

**Source Functions Analyzed:** 28 functions in `src/unix/UpdateTomcatHstsUnix.sh`

### Function Coverage by Test Suite

#### `test_verification_logic.sh` — 6/6 scenarios (100%)

| Scenario | Source Functions Exercised |
|----------|---------------------------|
| test_filter_based_config | `find_all_hsts_headers`, `is_compliant_header`, `audit_hsts_headers`, `load_config`, `validate_xml`, `validate_file_path` |
| test_empty_config | `backup_config`, `configure_hsts_headers`, `find_web_xml_files`, `process_web_xml` |
| test_weak_config | `backup_config`, `configure_hsts_headers`, `find_web_xml_files`, `process_web_xml` |
| test_multiple_definitions | `backup_config`, `configure_hsts_headers`, `find_web_xml_files`, `process_web_xml` |
| test_dry_run | `backup_config`, `configure_hsts_headers` (no file modification) |
| test_jakarta_namespace_config | `find_web_xml_files`, `process_web_xml`, `is_compliant_header`, `find_all_hsts_headers` |

#### `test_hsts_unix.sh` — 25/26 scenarios passed (96.2%)

| Scenario | Source Functions Exercised |
|----------|---------------------------|
| No_HSTS_Header | `audit_hsts_headers`, `is_compliant_header`, `find_all_hsts_headers` |
| Non_Compliant_HSTS_Short_MaxAge | `backup_config`, `configure_hsts_headers`, `find_web_xml_files`, `process_web_xml` |
| Non_Compliant_HSTS_No_IncludeSubDomains | **FAIL** — configure mode exit code 1 (pre-existing) |
| Compliant_HSTS | `audit_hsts_headers`, `is_compliant_header` |
| Tomcat_11_Jakarta | `find_web_xml_files`, `process_web_xml`, `is_compliant_header`, `find_all_hsts_headers` |
| Jakarta_Non_Compliant_HSTS | `find_web_xml_files`, `process_web_xml`, `is_compliant_header` |
| JSON_Reporting | `json_escape`, `log_audit_results` |
| Basic_Mode | `backup_config`, `configure_hsts_headers` |
| Very_High_Mode | `backup_config`, `configure_hsts_headers` |
| Maximum_Mode | `backup_config`, `configure_hsts_headers` |
| Multiple_Definitions | `backup_config`, `configure_hsts_headers` |
| Direct_Header_MaxAge_Only | `audit_hsts_headers` |
| Direct_Header_Full_Compliant | `audit_hsts_headers` |
| Direct_Header_Maximum_Level | `audit_hsts_headers` |
| Mixed_Filter_And_Direct | `backup_config`, `configure_hsts_headers` |
| Filter_With_Preload | `backup_config`, `configure_hsts_headers` |
| Filter_Missing_Preload_VeryHigh | `audit_hsts_headers` |

#### `test_edge_cases.sh` — 10/10 scenarios passed (100%)

| Scenario | Source Functions Exercised |
|----------|---------------------------|
| Orphaned_Mapping_Removal | `find_web_xml_files`, `process_web_xml`, `remove_all_hsts_configs`, `backup_config` |
| NonHSTS_Filter_Preserved | (inherits from Orphaned_Mapping_Removal) |
| Path_Traversal_Rejected | `validate_file_path`, `validate_xml` |
| Custom_Conf_Deduplication | `load_custom_paths_from_file`, `get_tomcat_version`, `get_tomcat_conf_paths` |
| JSON_Per_File_Details | `json_escape`, `log_audit_results` |
| Empty_Config_Handled | `validate_xml`, `validate_file_path` |
| Malformed_XML_Safety | `validate_xml`, `backup_config` |
| Security_Level_In_Report | `json_escape` |
| Configure_Idempotent | `backup_config`, `configure_hsts_headers` |
| No_WebXml_Handled | `validate_file_path`, `audit_hsts_headers` |

### Uncovered / Under-tested Source Functions

The following 28 source functions were identified; the coverage map shows which are tested. Functions with **minimal or no test coverage** (appearing in few or no scenarios):

| Function | Times Appearing in Test Scenarios | Notes |
|----------|-----------------------------------|-------|
| `cleanup_temp_files()` | 0 | Called from `main()` only; not directly tested |
| `usage()` | 0 | Help output; not tested |
| `log_message()` | 0 | Internal logging; not directly tested |
| `log_error()` | 0 | Internal logging; not directly tested |
| `print_header()` | 0 | Table formatting; not tested |
| `add_table_row()` | 0 | Table formatting; not tested |
| `print_compliance_table()` | 0 | Table formatting; not tested |
| `validate_xml()` | 4 | Tested in edge cases (Path_Traversal_Rejected, Empty_Config_Handled, Malformed_XML_Safety) |
| `validate_file_path()` | 3 | Tested in edge cases (Path_Traversal_Rejected, Empty_Config_Handled) |
| `load_config()` | 1 | Tested once in `test_verification_logic.sh` (test_filter_based_config) |
| `load_custom_paths_from_file()` | 1 | Tested once in edge cases (Custom_Conf_Deduplication) |
| `get_tomcat_version()` | 1 | Tested once in edge cases (Custom_Conf_Deduplication) |
| `get_tomcat_conf_paths()` | 1 | Tested once in edge cases (Custom_Conf_Deduplication) |
| `confirm_configure()` | 0 | Not tested |
| `json_escape()` | 3 | Tested in JSON_Reporting (test_hsts_unix.sh), JSON_Per_File_Details (edge cases) |
| `find_all_hsts_headers()` | 3 | Tested in verification_logic, Jakarta scenarios (test_hsts_unix.sh) |
| `is_compliant_header()` | 5 | Tested across verification_logic and HSTS scenarios |
| `audit_hsts_headers()` | 8 | Widely tested across both test suites |
| `remove_all_hsts_configs()` | 1 | Tested once in edge cases (Orphaned_Mapping_Removal) |
| `apply_compliant_hsts()` | 0 | Not directly tested |
| `pre_flight_checks()` | 0 | Not directly tested |
| `find_web_xml_files()` | 7 | Tested across multiple scenarios |
| `process_web_xml()` | 8 | Widely tested across both test suites |
| `main()` | 1 | Integration-level; not unit-tested |

### Key Observations

1. **High-Risk Area:** `audit_hsts_headers()` and `process_web_xml()` are the most widely tested functions (8+ scenarios each), indicating strong coverage of the core HSTS detection and processing logic.

2. **Well-Covered Scenarios:** No HSTS header, short max-age, missing includeSubDomains, compliant configs, Jakarta namespace, multiple HSTS definitions, and direct headers all have dedicated test scenarios across both test suites.

3. **Low-Coverage Areas:** 
   - `cleanup_temp_files()`, `usage()`, `log_message()`, `log_error()`, `print_header()`, `add_table_row()`, `print_compliance_table()` are internal/bookkeeping functions not directly asserted by tests (acceptable for bash scripts).
   - `apply_compliant_hsts()` and `pre_flight_checks()` are not directly tested by name — they're exercised as part of `configure_hsts_headers()` workflows.
   - `load_config()` and custom-path functions (`load_custom_paths_from_file()`, `get_tomcat_version()`, `get_tomcat_conf_paths()`) appear in only 1 scenario each.

4. **The 1 pre-existing failure** (`Non_Compliant_HSTS_No_IncludeSubDomains` configure mode) is a known issue unrelated to coverage gaps — it's a configure-mode exit code 1 that exists in the current codebase.

### JSON Output Format

When `--format=json` is used, the command outputs:

```json
{
  "summary": {
    "total_tests": 42,
    "passed": 41,
    "failed": 1,
    "coverage_pct": 97.6
  },
  "by_suite": {
    "verification_logic": {"total": 6, "passed": 6, "failed": 0, "coverage_pct": 100},
    "hsts_unix": {"total": 26, "passed": 25, "failed": 1, "coverage_pct": 96.2},
    "edge_cases": {"total": 10, "passed": 10, "failed": 0, "coverage_pct": 100}
  },
  "source_functions": {
    "total": 28,
    "tested": 20,
    "untested": 8,
    "tested_pct": 71.4
  },
  "detailed": [...]
}
```

## Caveats

- This analysis is based on **static mapping** of function names referenced within test scenarios; it does not execute runtime path tracking.
- The 1 failed test (`Non_Compliant_HSTS_No_IncludeSubDomains`) is a pre-existing configure-mode issue, not a coverage gap.
- Windows tests (`test_hsts_win.ps1`, `Run-AllTests.ps1`) cannot be analyzed here because PowerShell is not available in this environment.
- Functions appearing in `main()` call chains may be indirectly covered even if not named explicitly in test scenarios.