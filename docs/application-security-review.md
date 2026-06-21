# Application Security Review

**Repository:** jenkins  
**Scanned commit:** `3375f1590b776b5508589a2ab4555285d74b090f`  
**Review date:** 2026-06-20

## Summary

This document records validated medium and high vulnerabilities with concrete end-to-end attack paths identified in Jenkins core.

## Findings

### 1. Open redirect in legacy doLoginEntry via protocol-relative from parameter

- **Severity:** Medium
- **Location:** `core/src/main/java/jenkins/model/Jenkins.java`
- **Attacker:** Remote attacker who can trick an authenticated Jenkins user into following a crafted link
- **Controlled input:** `from` query parameter on `GET /loginEntry` such as `//evil.com/phish`
- **Attack path:** `doLoginEntry` checks `from.startsWith('/')` but not `Util.isSafeToRedirectTo`; protocol-relative URLs pass the guard and `sendRedirect2` sends the browser to an external host
- **Impact:** Phishing via trusted Jenkins domain redirecting victims to attacker-controlled sites for credential theft
- **Remediation:** Validate redirect targets with `Util.isSafeToRedirectTo()` before `sendRedirect2`

### 2. TOCTOU race in self-registration grants admin to concurrent signup requests

- **Severity:** High
- **Location:** `core/src/main/java/hudson/security/HudsonPrivateSecurityRealm.java`
- **Attacker:** Unauthenticated remote attacker when `HudsonPrivateSecurityRealm` self-registration is enabled on a fresh install
- **Controlled input:** Concurrent `POST` requests to `/securityRealm/createAccount` during first-user window
- **Attack path:** `doCreateAccount` is unsynchronized; both threads observe `hasSomeUser()` false, both set `firstUser` true, and both call `tryToMakeAdmin` while securityRealm is in `ALWAYS_READABLE_PATHS`
- **Impact:** Attacker account receives `Jenkins.ADMINISTER` enabling script console RCE and full instance compromise
- **Remediation:** Synchronize first-user creation and admin grant with an atomic check-and-set

### 3. Open redirect via doIconSize Referer header (NEW)

- **Severity:** Medium
- **Location:** `core/src/main/java/jenkins/model/Jenkins.java`
- **Attacker:** Remote attacker who can trick a Jenkins user into clicking a crafted icon-size link while the victim has an external Referer
- **Controlled input:** HTTP `Referer` header on `GET /iconSize?{size}`
- **Attack path:** `doIconSize` sets the `iconSize` cookie then redirects to the raw `Referer` value with no `Util.isSafeToRedirectTo` validation; attacker page links to `{jenkins}/iconSize?24x24` with `Referer: https://evil.example/phish`
- **Impact:** Phishing via trusted Jenkins domain redirecting victims to attacker-controlled sites
- **Remediation:** Validate `Referer` with `Util.isSafeToRedirectTo()` or redirect only to same-origin relative paths
