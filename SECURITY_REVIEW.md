# Application Security Review

Commit: `3375f1590b776b5508589a2ab4555285d74b090f`

## New Finding (2026-06-27)

### CSRF forced logout via unauthenticated GET to /logout (Medium)

- **Location:** `core/src/main/java/jenkins/model/Jenkins.java`
- **Attacker:** Remote attacker who can cause an authenticated Jenkins user to load attacker-controlled content
- **Controlled input:** Cross-site GET request to `/logout` (for example via `<img src="https://jenkins.example.com/logout">`)
- **Attack path:** `doLogout()` lacks `@RequirePOST`. `CrumbFilter` validates CSRF only for POST requests, so browsers send the victim's session cookies on a cross-origin GET and Jenkins invalidates the session.
- **Impact:** Silent forced logout of authenticated users, disrupting in-progress work and CI monitoring
- **Remediation:** Add `@RequirePOST` to `doLogout()` and require a valid CSRF crumb
