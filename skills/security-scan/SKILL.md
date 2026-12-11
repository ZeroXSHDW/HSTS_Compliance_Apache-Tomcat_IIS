---
name: security-scan
description: Run security scan using AgentShield against agent, hook, MCP, permission, and secret surfaces, then produce a prioritized remediation plan
origin: ECC
---

# Security Scan Skill

Run AgentShield against the current project or a target path, then turn the findings into a prioritized remediation plan.

## When to Activate

Use this skill when:

- You need to perform a comprehensive security assessment of a Claude Code project
- You want to scan for hardcoded secrets, broad permissions, executable hooks, and MCP server configurations
- You need to generate a security grade and remediation order
- You want to filter findings by severity (low, medium, high, critical)
- You need to apply auto-fixes for safe, explicitly marked vulnerabilities
- You're preparing a security report for handoff or CI integration

## Core Concepts

### Security Scan Phases

1. **AgentShield Scan** - Executes the AgentShield scanner against the target path, examining:

   - Agent prompts and their handling of untrusted content
   - Hook configurations and their permissions
   - MCP server configurations (shell, filesystem, remote transport, unpinned npx)
   - Secret surfaces (hardcoded passwords, API keys, tokens)
   - Permission surfaces (broad agent permissions, executable hooks)
   - Secret surfaces in scripts and configurations

2. **Findings Classification** - Separates findings by:

   - **Severity**: critical, high, medium, low
   - **Runtime confidence**: high confidence (runtime findings) vs. lower confidence (template/examples)
   - **Auto-fixability**: whether the finding can be safely auto-fixed

3. **Remediation Planning** - Produces a prioritized order for fixing findings, with:
   - Exact file paths and line numbers
   - Why each issue matters (security rationale)
   - Whether it's safe to auto-fix
   - Before/after comparison when fixes are applied

### Output Format

The scan returns:

1. **Security grade and score** (e.g., "B+", 85/100)
2. **Counts by severity and runtime confidence**
3. **Critical/high findings** with exact paths, severity, confidence, and remediation
4. **Lower-confidence findings** grouped separately (docs examples, templates, plugins)
5. **Remediation order** - prioritized list of what to fix first
6. **Commands run** and whether scan was local, CI, or npx-backed

## Usage Examples

### Basic Scan

```bash
/security-scan
```

This runs a security scan on the current project directory using default settings.

### Scan with Filters

```bash
/security-scan --format markdown --min-severity high
```

Runs the scan and only reports high and critical findings in markdown format.

### Scan with Auto-Fix

```bash
/security-scan --fix
```

Runs the scan and applies auto-fixes for findings explicitly marked as safe and auto-fixable.

### Scan Specific Path

```bash
/security-scan . --format json --min-severity medium
```

Runs the scan on the current directory and outputs results as JSON, filtering to medium severity and above.

## Code Examples

### Interpreting Scan Results

```typescript
interface ScanResult {
  grade: string; // e.g., "A", "B+", "C"
  score: number; // 0-100
  critical: Finding[];
  high: Finding[];
  medium: Finding[];
  low: Finding[];
  remediationOrder: RemediationItem[];
}

interface Finding {
  path: string;
  severity: "critical" | "high" | "medium" | "low";
  confidence: "high" | "medium" | "low";
  message: string;
  line?: number;
  remediation: string;
  autoFixable: boolean;
}

interface RemediationItem {
  priority: number; // 1 = highest priority
  finding: Finding;
  action: "apply_fix" | "manual_review" | "document";
  estimatedEffort: "low" | "medium" | "high";
}
```

### Sample Remediation Workflow

```typescript
async function applyAutoFixes(scanResults: ScanResult) {
  for (const item of scanResults.remediationOrder) {
    if (item.action === "apply_fix" && item.finding.autoFixable) {
      // Apply the fix
      await applyFix(item.finding);
    }
  }
}
```

### CI Integration Example

```yaml
# GitHub Actions workflow
name: Security Scan

on:
  push:
    branches: [main]
  pull_request:

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run security scan
        run: npx ecc-agentshield scan --path "." --format json --min-severity medium
      - name: Fail on critical findings
        if: contains(steps.security-scan.outputs.findings, 'critical')
        run: |
          echo "Critical findings detected, failing build"
          exit 1
```

## Anti-Patterns

❌ **Skipping the scan** - Don't proceed with changes without first running a security scan on the affected areas.

❌ **Ignoring confidence levels** - Distinguish between runtime findings (high confidence) and template/examples (lower confidence) before acting.

❌ **Auto-fixing everything** - Only auto-fix findings explicitly marked as safe and auto-fixable. Critical and high findings should always be manually reviewed first.

❌ **Mixing finding categories** - Keep lower-confidence inventory (docs examples, template examples, plugin manifests) separate from actual runtime findings.

❌ **Not re-scanning after fixes** - Always re-run the scan after applying fixes to verify remediation and report before/after scores.

## Best Practices

✅ **Always separate lower-confidence inventory** from runtime findings before acting on them.

✅ **Start with critical findings** - Address critical severity issues first, as they pose the greatest risk.

✅ **Review auto-fixable items carefully** - Even auto-fixable findings should be reviewed to ensure the fix doesn't break functionality.

✅ **Re-run after remediation** - Always re-scan after applying fixes to confirm the security grade improves.

✅ **Document exceptions** - If a finding is acknowledged as acceptable risk, document the rationale in the remediation plan.

✅ **Use appropriate format** - Choose output format based on purpose: `text` for quick checks, `markdown` for handoffs, `json` for CI, `html` for standalone reports.

✅ **Set min-severity thresholds** in CI to fail builds on critical/high findings.

✅ **Maintain scan history** - Track security grades over time to identify trends and improvements.

✅ **Combine with other checks** - Use security scans alongside dependency checks, secret scanning, and code quality tools.

## Related Skills

- `agents/security-reviewer.md` - Security-focused code review agent
- `skills/tdd-workflow/` - Test-driven development workflow (integrates with security scanning)
- `skills/security-review/` - Security review checklist and best practices

## References

- [AgentShield Scanner](https://github.com/affaan-m/agentshield) - The underlying scanning engine
- [OWASP Top Ten](https://owasp.org/www-project-top-ten/) - Standard web application security risks
- [Bash Secure Coding Guide](https://wiki.sei.cmu.edu/confluence/display/csafe/Bash+Secure+Coding+Rules) - Bash security best practices
- [PowerShell Security Best Practices](https://docs.microsoft.com/powershell/scripting/security/) - PowerShell security guidelines