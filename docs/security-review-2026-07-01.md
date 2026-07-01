# Security Review — 2026-07-01

Commit scanned: `3375f1590b776b5508589a2ab4555285d74b090f`

**Findings:** 10 (2 new in this scan)

## New findings (this scan)

### Medium: CSRF forced quiet-down via deprecated Stapler doQuietDown overload accepting GET

- **Location:** `core/src/main/java/jenkins/model/Jenkins.java`
- **Attacker:** Remote site operator embedding a URL visited by a Jenkins user with MANAGE permission
- **Attack path:** Deprecated doQuietDown(boolean,int) overload lacks @RequirePOST and delegates via direct Java call bypassing Stapler POST enforcement on the @RequirePOST implementation
- **Impact:** Denial of service halting new builds until an admin cancels quiet-down

### Medium: Unauthenticated inbound agent name enumeration via WebSocketAgents

- **Location:** `core/src/main/java/jenkins/agents/WebSocketAgents.java`
- **Attacker:** Unauthenticated remote client reaching /wsagents
- **Attack path:** JnlpAgentReceiver.DATABASE.exists(agent) is evaluated before secret validation returning 400 no such agent versus 403 incorrect secret enabling enumeration
- **Impact:** Information disclosure of valid inbound agent names aiding targeted impersonation attacks

## All tracked findings

- **Medium:** Open redirect in legacy doLoginEntry via protocol-relative from parameter
- **Medium:** TOCTOU race in self-registration grants admin to concurrent signup requests
- **Medium:** Open redirect via doIconSize Referer header
- **Medium:** Open redirect in doSecured via protocol-relative OriginalRestOfPath
- **Medium:** Open redirect via DirectoryBrowserSupport Host header poisoning
- **Medium:** Open redirect in doLoginEntry via backslash from parameter bypass
- **Medium:** Open redirect in doSecured via backslash OriginalRestOfPath bypass
- **High:** CSRF forced logout via unauthenticated GET to /logout
- **High:** CSRF forced quiet-down via deprecated Stapler doQuietDown overload accepting GET
- **High:** Unauthenticated inbound agent name enumeration via WebSocketAgents
