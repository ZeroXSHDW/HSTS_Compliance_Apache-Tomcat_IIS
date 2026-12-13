---
description: Fix build and TypeScript errors with minimal changes
---

# Build Fix

## Purpose

Fix build errors and TypeScript compilation issues with minimal, targeted changes. This command invokes the `build-error-resolver` agent to diagnose and resolve build failures.

## Usage

````md
/build-fix
````

Or with a specific file or error context:

````md
/build-fix <file-path>
````

## Workflow

1. **Analyze the build error** — The `build-error-resolver` agent examines the recent build output, identifies the root cause, and determines the minimal set of changes needed to fix it.

2. **Apply targeted fixes** — The agent makes focused modifications to the codebase, prioritizing:
   - Type errors with precise corrections
   - Import/path issues
   - Configuration problems
   - Syntax errors

3. **Verify the fix** — After applying changes, the agent re-runs the build to confirm the errors are resolved.

4. **Report results** — The user receives a summary of:
   - Errors found and resolved
   - Changes made
   - Any remaining issues or recommendations

## Output

The user receives a detailed report including:
- The build errors that were identified
- The specific fixes applied
- Whether the build now passes
- Any warnings or follow-up actions needed

## Examples

````md
/build-fix
````
Runs the build error resolver on the current project.

````md
/build-fix src/components/MyComponent.tsx
````
Targets the build error resolver at a specific file.

````md
/build-fix --check-only
````
Checks for build errors without applying fixes.
````

## Notes

- This command requires an active build/error context (recent build output or TypeScript errors)
- The `build-error-resolver` agent specializes in minimal-change fixes to avoid unnecessary refactoring
- For complex build systems, it may be necessary to run the command multiple times to resolve cascading errors