# /tdd — Test-Driven Development Workflow

Use this command to run the project's TDD cycle.

## Usage

```
/tdd [phase] [options]
```

**Phases:**
- `baseline` — run full test suite, show pass/fail summary (default)
- `red` — write a failing test for a new behavior, then run to confirm it fails
- `green` — implement minimal code to make the failing test pass
- `refactor` — clean up implementation while keeping tests green
- `cycle` — run red→green→refactor loop for a described feature/bug

**Options:**
- `--scope=unix|windows|all` — which test suite (default: `unix` on Linux, `all` if pwsh available)
- `--filter=<pattern>` — run only tests matching pattern (bash: grep, PowerShell: Where-Object)
- `--verbose` — show full test output

## Examples

```bash
# 1. Establish baseline (run all tests, show summary)
/tdd baseline

# 2. Start a TDD cycle for a specific improvement
/tdd cycle "Add support for Tomcat 11 Jakarta namespace in HSTS header removal"

# 3. Just run the red phase (write & run failing test)
/tdd red --scope=unix "HSTS header with preload directive should be recognized as compliant"

# 4. Run full cycle with verbose output
/tdd cycle --verbose "Fix edge case: multiple <filter> elements with HSTS config"
```

## Workflow Rules (enforced by this command)

1. **Red first**: No implementation code before a failing test exists
2. **Minimal green**: Write only enough code to pass the test
3. **Refactor freely**: Any cleanup after green is allowed if tests stay green
4. **No skipping**: All phases must complete in order

## Project Test Structure

```
tests/
├── unix/
│   ├── test_hsts_unix.sh          # Main test runner
│   ├── test_verification_logic.sh # Unit tests for verification functions
│   ├── test_edge_cases.sh         # Edge case tests
│   └── verify_enhanced_audit_unix.sh
└── Run-AllTests.ps1               # Windows test orchestrator
```

## Integration

This command wraps the existing test runners. On Linux, Unix tests run natively. On Windows or with pwsh, both suites can run.