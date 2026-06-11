# Application Security Review

**Commit:** `3375f1590b776b5508589a2ab4555285d74b090f`  
**Scan date:** 2026-06-10 (PST)

## Findings

### 1. [HIGH] TOCTOU race in self-registration grants admin to concurrent signup requests

**Location:** `core/src/main/java/hudson/security/HudsonPrivateSecurityRealm.java`

| Field | Detail |
|-------|--------|
| Attacker | Unauthenticated remote attacker when `HudsonPrivateSecurityRealm` self-registration is enabled on a fresh install |
| Controlled input | Concurrent POST requests to `/securityRealm/createAccount` during the first-user window |
| Attack path | `doCreateAccount` is unsynchronized; both threads observe `hasSomeUser()` false, both set `firstUser` true, and both call `tryToMakeAdmin` while `securityRealm` is in `ALWAYS_READABLE_PATHS` |
| Impact | Attacker account receives `Jenkins.ADMINISTER`, enabling script console RCE and full instance compromise |

**Remediation:** Synchronize `_doCreateAccount` (as `doCreateFirstAccount` already is) or use an atomic first-user claim before `createAccount` completes.

---

### 2. [MEDIUM] Open redirect in legacy `doLoginEntry` via protocol-relative `from` parameter

**Location:** `core/src/main/java/jenkins/model/Jenkins.java`

| Field | Detail |
|-------|--------|
| Attacker | Remote attacker who can trick an authenticated Jenkins user into following a crafted link |
| Controlled input | `from` query parameter on `GET /loginEntry`, e.g. `//evil.com/phish` |
| Attack path | `doLoginEntry` checks `from.startsWith("/")` but not `Util.isSafeToRedirectTo`; protocol-relative URLs pass the guard and `sendRedirect2` sends the browser to an external host |
| Impact | Phishing via trusted Jenkins domain redirecting victims to attacker-controlled sites for credential theft |

**Remediation:** Replace `from.startsWith("/")` with `Util.isSafeToRedirectTo(from)` as used in `AuthenticationSuccessHandler`.
