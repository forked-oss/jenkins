# Application Security Review

Automated security findings for **jenkins**.

- **Generated:** 2026-06-26 02:00 UTC
- **Scanned commit:** `3375f1590b776b5508589a2ab4555285d74b090f`
- **Active findings:** 7

## Summary

| Severity | Count |
|----------|------:|
| high | 1 |
| medium | 6 |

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

### 2. Open redirect in DirectoryBrowserSupport via attacker-controlled Host header

- **Severity:** medium
- **Status:** active
- **Location:** core/src/main/java/hudson/model/DirectoryBrowserSupport.java
- **Commit:** 3375f1590b776b5508589a2ab4555285d74b090f
- **Detected (PST):** 2026-06-24T19:00:00-07:00
- **Attacker:** Remote attacker who can send HTTP requests with a crafted Host header to Jenkins
- **Controlled input:** Host header on directory browse requests where the path does not end with /
- **Attack path:** When serving a directory without trailing slash, sendRedirect2 uses req.getRequestURL() which is built from the client-supplied Host header without validation
- **Impact:** Phishing via trusted Jenkins domain redirecting victims to attacker-controlled hosts

### 3. Open redirect in doLoginEntry via backslash-prefixed from parameter

- **Severity:** medium
- **Status:** active
- **Location:** core/src/main/java/jenkins/model/Jenkins.java
- **Commit:** 3375f1590b776b5508589a2ab4555285d74b090f
- **Detected (PST):** 2026-06-24T19:00:00-07:00
- **Attacker:** Remote attacker who can trick an authenticated Jenkins user into following a crafted login link
- **Controlled input:** from query parameter on GET /loginEntry such as /\evil.com/phish
- **Attack path:** doLoginEntry checks from.startsWith('/') but not Util.isSafeToRedirectTo; backslash-prefixed paths pass the leading-slash guard and sendRedirect2 follows browser-specific backslash URL handling to external hosts
- **Impact:** Phishing via trusted Jenkins domain redirecting victims to attacker-controlled sites for credential theft

### 4. Open redirect in doSecured via protocol-relative OriginalRestOfPath

- **Severity:** medium
- **Status:** active
- **Location:** core/src/main/java/jenkins/model/Jenkins.java
- **Commit:** 3375f1590b776b5508589a2ab4555285d74b090f
- **Detected (PST):** 2026-06-22T19:32:34-07:00
- **Reported:** https://github.com/forked-oss/jenkins/pull/15
- **Attacker:** Remote attacker who can trick an authenticated Jenkins user into following a crafted link
- **Controlled input:** URL path after /secured/ such as //evil.com/phish via getOriginalRestOfPath
- **Attack path:** doSecured builds redirect from contextPath plus restOfPath without Util.isSafeToRedirectTo; protocol-relative paths pass through sendRedirect2
- **Impact:** Phishing via trusted Jenkins domain redirecting victims to attacker-controlled sites for credential theft

### 5. Open redirect in legacy doLoginEntry via protocol-relative from parameter

- **Severity:** medium
- **Status:** active
- **Location:** core/src/main/java/jenkins/model/Jenkins.java
- **Commit:** 3375f1590b776b5508589a2ab4555285d74b090f
- **Detected (PST):** 2026-06-10T19:16:29-07:00
- **Attacker:** Remote attacker who can trick an authenticated Jenkins user into following a crafted link
- **Controlled input:** from query parameter on GET /loginEntry such as //evil.com/phish
- **Attack path:** doLoginEntry checks from.startsWith('/') but not Util.isSafeToRedirectTo; protocol-relative URLs pass the guard and sendRedirect2 sends the browser to an external host
- **Impact:** Phishing via trusted Jenkins domain redirecting victims to attacker-controlled sites for credential theft

### 6. Open redirect via doIconSize Referer header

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

### 7. Open redirect in doSecured via backslash OriginalRestOfPath bypass

- **Severity:** medium
- **Status:** active
- **Location:** core/src/main/java/jenkins/model/Jenkins.java
- **Commit:** 3375f1590b776b5508589a2ab4555285d74b090f
- **Detected (PST):** 2026-06-25T19:00:36-07:00
- **Attacker:** Remote attacker who can trick an authenticated Jenkins user into following a crafted Basic-auth link
- **Controlled input:** URL path after /secured/ such as /\evil.com/phish via getOriginalRestOfPath
- **Attack path:** doSecured builds redirect from contextPath plus restOfPath without Util.isSafeToRedirectTo; backslash-prefixed paths pass leading-slash guard and sendRedirect2 follows browser-specific backslash URL handling to external hosts
- **Impact:** Post-authentication phishing via trusted Jenkins domain redirecting victims to attacker-controlled sites
