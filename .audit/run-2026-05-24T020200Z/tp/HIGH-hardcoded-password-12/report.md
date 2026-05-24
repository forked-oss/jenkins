# hardcoded-password

| Field | Value |
|-------|-------|
| Severity | HIGH |
| Repository | jenkins |
| Commit | 3375f1590b776b5508589a2ab4555285d74b090f |
| File | /agent/repos/jenkins/cli/src/test/java/hudson/cli/PrivateKeyProviderTest.java |
| Line | 88 |

## Summary

Pattern `password\s*=\s*["\x27][^"\x27]{8,}` matched in source.

## Status

True positive (heuristic pattern match — requires manual validation).
