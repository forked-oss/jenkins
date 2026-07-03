# Application Security Review — jenkins

**Scan commit:** `3375f1590b776b5508589a2ab4555285d74b090f`  
**Review date:** 2026-07-03 (PST)

No new findings this scan.

## Active findings inventory

| Severity | Location | Title |
|----------|----------|-------|
| medium | core/src/main/java/jenkins/model/Jenkins.java | Open redirect in legacy doLoginEntry via protocol-relative from parameter |
| high | core/src/main/java/hudson/security/HudsonPrivateSecurityRealm.java | TOCTOU race in self-registration grants admin to concurrent signup requests |
| medium | core/src/main/java/jenkins/model/Jenkins.java | Open redirect via doIconSize Referer header |
| medium | core/src/main/java/jenkins/model/Jenkins.java | Open redirect in doSecured via protocol-relative OriginalRestOfPath |
| medium | core/src/main/java/hudson/model/DirectoryBrowserSupport.java | Open redirect via DirectoryBrowserSupport Host header poisoning |
| medium | core/src/main/java/jenkins/model/Jenkins.java | Open redirect in doLoginEntry via backslash from parameter bypass |
| medium | core/src/main/java/jenkins/model/Jenkins.java | Open redirect in doSecured via backslash OriginalRestOfPath bypass |
| medium | core/src/main/java/jenkins/model/Jenkins.java | CSRF forced logout via unauthenticated GET to /logout |
| medium | core/src/main/java/jenkins/model/Jenkins.java | CSRF forced quiet-down via deprecated Stapler doQuietDown overload accepting GET |
| medium | core/src/main/java/jenkins/agents/WebSocketAgents.java | Unauthenticated inbound agent name enumeration via WebSocketAgents |

Findings tracked in automation memory (`jenkins---flagged-vulnerabilities.json`).
