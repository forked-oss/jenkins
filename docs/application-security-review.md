# Application Security Review — jenkins

**Scanned commit:** `3375f1590b776b5508589a2ab4555285d74b090f`
**Review date:** 2026-06-11 (PST)

Validated medium, high, and critical findings with end-to-end attack paths.

## [MEDIUM] Open redirect in doLoginEntry via protocol-relative from

- **Location:** `core/src/main/java/jenkins/model/Jenkins.java`
- **Attacker:** Remote attacker
- **Controlled input:** from=//evil.com on /loginEntry
- **Attack path:** startsWith('/') check passes protocol-relative URLs
- **Impact:** Phishing via trusted Jenkins redirect

## [HIGH] TOCTOU race grants admin on concurrent self-registration

- **Location:** `core/src/main/java/hudson/security/HudsonPrivateSecurityRealm.java`
- **Attacker:** Unauthenticated attacker on fresh install with self-registration
- **Controlled input:** Concurrent createAccount POSTs
- **Attack path:** Unsynchronized doCreateAccount; both threads get firstUser admin
- **Impact:** Jenkins.ADMINISTER and script console RCE

## [MEDIUM] Open redirect in doIconSize via Referer header [NEW]

- **Location:** `core/src/main/java/jenkins/model/Jenkins.java`
- **Attacker:** External phisher
- **Controlled input:** Referer header on /iconSize/<size>
- **Attack path:** sendRedirect2 to raw Referer without validation
- **Impact:** Phishing via trusted Jenkins origin
