# Application Security Review — jenkins

**Scanned commit:** `3375f1590b776b5508589a2ab4555285d74b090f`
**Review date:** 2026-06-14 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.
This document is for maintainer triage; follow each project's security disclosure process before public discussion.

## 1. [MEDIUM] Open redirect in legacy doLoginEntry via protocol-relative from parameter

- **Location:** `core/src/main/java/jenkins/model/Jenkins.java`
- **Attacker:** Remote attacker tricking authenticated Jenkins user into following crafted link
- **Controlled input:** from query parameter on GET /loginEntry such as //evil.com/phish
- **Attack path:** doLoginEntry checks from.startsWith('/') but not Util.isSafeToRedirectTo; protocol-relative URLs pass guard and sendRedirect2 sends browser to external host
- **Impact:** Phishing via trusted Jenkins domain redirecting victims to attacker-controlled sites

## 2. [HIGH] TOCTOU race in self-registration grants admin to concurrent signup requests

- **Location:** `core/src/main/java/hudson/security/HudsonPrivateSecurityRealm.java`
- **Attacker:** Unauthenticated remote attacker when self-registration enabled on fresh install
- **Controlled input:** Concurrent POST requests to /securityRealm/createAccount during first-user window
- **Attack path:** doCreateAccount unsynchronized; both threads observe hasSomeUser() false, both set firstUser true, both call tryToMakeAdmin
- **Impact:** Attacker account receives Jenkins.ADMINISTER enabling script console RCE and full instance compromise
