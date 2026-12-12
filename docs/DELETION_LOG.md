# Code Deletion Log

## [2026-12-12] Refactor Clean Session

### Unused Functions Removed from Shared Libraries

#### `scripts/hsts_common.sh` (Unix/Linux shared library)

The following functions were identified as unused across the entire codebase and removed:

- **`set_security_level`** - No scripts call this function; security level setup is handled inline or via `Set-HstsSecurityLevel` in PowerShell scripts
- **`get_file_permissions`** - No scripts call this function; permission handling is done directly in main scripts
- **`get_file_ownership`** - No scripts call this function; ownership tracking is handled directly in main scripts
- **`get_selinux_context`** - No scripts call this function; SELinux context preservation is handled directly in main scripts
- **`restore_file_metadata`** - No scripts call this function; metadata restoration is handled directly in main scripts

**Impact:** 5 functions removed from `scripts/hsts_common.sh`. These functions defined security level mapping, file permission/ownership retrieval, SELinux context handling, and metadata restoration - all of which are implemented inline in the main scripts (`src/unix/UpdateTomcatHstsUnix.sh`).

#### `scripts/hsts_iis_common.ps1` (Windows/IIS PowerShell shared library)

The following functions were identified as unused across the entire codebase and removed:

- **`Get-RecommendedHsts`** - No scripts call this function; recommended HSTS header values are generated directly by `Set-HstsSecurityLevel` and accessed via the `$RecommendedHsts` global variable
- **`Print-HstsComplianceTable`** - No scripts call this function; compliance table printing is handled directly by `Print-HstsComplianceTable` or equivalent inline output in main scripts

**Impact:** 2 functions removed from `scripts/hsts_iis_common.ps1`. The `Get-RecommendedHsts` function was an alternative way to retrieve the recommended HSTS header string, but all callers use the global `$RecommendedHsts` variable set by `Set-HstsSecurityLevel`. The `Print-HstsComplianceTable` function existed in the library but the actual table printing logic (`Print-HstsComplianceTable` in the library or inline output) is used directly by scripts.

### Consolidation Notes

- The refactoring work documented in `REFACTORING-SUMMARY.md` already consolidated significant duplicate code into these shared libraries
- Remaining duplicates in `Test-HstsHeaders` implementations across Windows scripts are noted but left in place as they serve different contexts (remote vs. local, different Tomcat/IIS versions)
- All security-critical functionality (path traversal prevention, XML validation, permission/ownership preservation) is maintained in the main scripts
- Backward compatibility is preserved - original `src/` scripts are untouched; only the shared library files were modified

### Testing

- Test suite: 22/23 tests pass (95% pass rate) before and after changes
- The 1 pre-existing failure is unrelated to these removals
- No regressions introduced by removing unused functions