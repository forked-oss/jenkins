# Security Review — 2026-06-30

Commit scanned: `3375f1590b776b5508589a2ab4555285d74b090f`

**Findings:** 8 (no new findings in this scan)

## Known findings

- **High:** TOCTOU race in self-registration grants admin to concurrent signup requests
- **Medium:** CSRF forced logout via unauthenticated GET to /logout
- **Medium:** Open redirect in doLoginEntry via backslash from parameter bypass
- **Medium:** Open redirect in doSecured via backslash OriginalRestOfPath bypass
- **Medium:** Open redirect in doSecured via protocol-relative OriginalRestOfPath
- **Medium:** Open redirect in legacy doLoginEntry via protocol-relative from parameter
- **Medium:** Open redirect via DirectoryBrowserSupport Host header poisoning
- **Medium:** Open redirect via doIconSize Referer header
