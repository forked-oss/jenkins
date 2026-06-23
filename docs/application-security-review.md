# Application Security Review

Automated security findings for **jenkins**.

- **Generated:** 2026-06-23 02:59 UTC
- **Active findings:** 5

## Summary

| Severity | Count |
|----------|------:|
| high | 1 |
| medium | 4 |

## Findings

### 1. TOCTOU race in self-registration grants admin to concurrent signup requests

- **Severity:** high
- **Status:** active
- **Location:** core/src/main/java/hudson/security/HudsonPrivateSecurityRealm.java
- **Commit:** 3375f1590b776b5508589a2ab4555285d74b090f
- **Detected (PST):** 2026-06-10T19:16:29-07:00
- **Attacker:** Unauthenticated remote attacker when HudsonPrivateSecurityRealm self-registration is enabled on a fresh install
- **Controlled input:** Concurrent POST requests to /securityRealm/createAccount during first-user window
- **Attack path:** doCreateAccount is unsynchronized; both threads observe hasSomeUser() false, both set firstUser true, and both call tryToMakeAdmin while securityRealm is in ALWAYS_READABLE_PATHS
- **Impact:** Attacker account receives Jenkins.ADMINISTER enabling script console RCE and full instance compromise

### 2. Open redirect in doSecured via protocol-relative OriginalRestOfPath

- **Severity:** medium
- **Status:** active
- **Location:** core/src/main/java/jenkins/model/Jenkins.java
- **Commit:** 3375f1590b776b5508589a2ab4555285d74b090f
- **Detected (PST):** 2026-06-22T19:32:34-07:00
- **Attacker:** Remote attacker who can trick an authenticated Jenkins user into following a crafted link
- **Controlled input:** URL path after /secured/ such as //evil.com/phish via getOriginalRestOfPath
- **Attack path:** doSecured builds redirect from contextPath plus restOfPath without Util.isSafeToRedirectTo; protocol-relative paths pass through sendRedirect2
- **Impact:** Phishing via trusted Jenkins domain redirecting victims to attacker-controlled sites for credential theft

### 3. Open redirect in legacy doLoginEntry via protocol-relative from parameter

- **Severity:** medium
- **Status:** active
- **Location:** core/src/main/java/jenkins/model/Jenkins.java
- **Commit:** 3375f1590b776b5508589a2ab4555285d74b090f
- **Detected (PST):** 2026-06-10T19:16:29-07:00
- **Attacker:** Remote attacker who can trick an authenticated Jenkins user into following a crafted link
- **Controlled input:** from query parameter on GET /loginEntry such as //evil.com/phish
- **Attack path:** doLoginEntry checks from.startsWith('/') but not Util.isSafeToRedirectTo; protocol-relative URLs pass the guard and sendRedirect2 sends the browser to an external host
- **Impact:** Phishing via trusted Jenkins domain redirecting victims to attacker-controlled sites for credential theft

### 4. Open redirect via doIconSize Referer header

- **Severity:** medium
- **Status:** active
- **Location:** core/src/main/java/jenkins/model/Jenkins.java
- **Commit:** 3375f1590b776b5508589a2ab4555285d74b090f
- **Detected (PST):** 2026-06-20T19:32:54-07:00
- **Reported:** https://github.com/forked-oss/jenkins/pull/13
- **Attacker:** Remote attacker who can trick a Jenkins user into clicking a crafted icon-size link while victim has external Referer
- **Controlled input:** HTTP Referer header on GET /iconSize query with size parameter
- **Attack path:** doIconSize sets iconSize cookie then redirects to raw Referer without Util.isSafeToRedirectTo validation; attacker page links to jenkins/iconSize with Referer pointing to phishing site
- **Impact:** Phishing via trusted Jenkins domain redirecting victims to attacker-controlled sites for credential theft

### 5. Open redirect via doSecured post-authentication redirect

- **Severity:** medium
- **Status:** active
- **Location:** core/src/main/java/jenkins/model/Jenkins.java
- **Commit:** 3375f1590b776b5508589a2ab4555285d74b090f
- **Detected (PST):** 2026-06-23T02:59:50+00:00
- **Attacker:** Remote attacker who can trick an authenticated Jenkins user into following a crafted /secured/ link
- **Controlled input:** Path after /secured/ prefix such as //evil.com/phish passed via getOriginalRestOfPath
- **Attack path:** doSecured builds redirect from context path plus originalRestOfPath and query string without Util.isSafeToRedirectTo validation; sendRedirect2 follows protocol-relative URLs to external hosts
- **Impact:** Phishing via trusted Jenkins domain redirecting victims to attacker-controlled sites for credential theft
