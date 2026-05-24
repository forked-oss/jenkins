# private-key-in-repo

| Field | Value |
|-------|-------|
| Severity | HIGH |
| Repository | jenkins |
| Commit | 3375f1590b776b5508589a2ab4555285d74b090f |
| File | /agent/repos/jenkins/cli/src/test/resources/hudson/cli/openssh-pkcs8 |
| Line | 1 |

## Summary

Pattern `BEGIN (RSA |OPENSSH )?PRIVATE KEY` matched in source.

## Status

True positive (heuristic pattern match — requires manual validation).
