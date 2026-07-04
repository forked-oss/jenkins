# Application Security Review Findings

Repository: [jenkins](https://github.com/forked-oss/jenkins)

Total active findings: 10

## Open redirect in legacy doLoginEntry via protocol-relative from parameter

**Severity:** medium

**Location:** core/src/main/java/jenkins/model/Jenkins.java

**Attacker:** Remote attacker who can trick an authenticated Jenkins user into following a crafted link

**Controlled input:** from query parameter on GET /loginEntry such as //evil.com/phish

**Attack path:** doLoginEntry checks from.startsWith('/') but not Util.isSafeToRedirectTo; protocol-relative URLs pass the guard and sendRedirect2 sends the browser to an external host

**Impact:** Phishing via trusted Jenkins domain redirecting victims to attacker-controlled sites for credential theft

## TOCTOU race in self-registration grants admin to concurrent signup requests

**Severity:** high

**Location:** core/src/main/java/hudson/security/HudsonPrivateSecurityRealm.java

**Attacker:** Unauthenticated remote attacker when HudsonPrivateSecurityRealm self-registration is enabled on a fresh install

**Controlled input:** Concurrent POST requests to /securityRealm/createAccount during first-user window

**Attack path:** doCreateAccount is unsynchronized; both threads observe hasSomeUser() false, both set firstUser true, and both call tryToMakeAdmin while securityRealm is in ALWAYS_READABLE_PATHS

**Impact:** Attacker account receives Jenkins.ADMINISTER enabling script console RCE and full instance compromise

## Open redirect via doIconSize Referer header

**Severity:** medium

**Location:** core/src/main/java/jenkins/model/Jenkins.java

**Attacker:** Remote attacker who can trick a Jenkins user into clicking a crafted icon-size link while victim has external Referer

**Controlled input:** HTTP Referer header on GET /iconSize query with size parameter

**Attack path:** doIconSize sets iconSize cookie then redirects to raw Referer without Util.isSafeToRedirectTo validation; attacker page links to jenkins/iconSize with Referer pointing to phishing site

**Impact:** Phishing via trusted Jenkins domain redirecting victims to attacker-controlled sites for credential theft

## Open redirect in doSecured via protocol-relative OriginalRestOfPath

**Severity:** medium

**Location:** core/src/main/java/jenkins/model/Jenkins.java

**Attacker:** Remote attacker who can trick an authenticated Jenkins user into following a crafted link

**Controlled input:** URL path after /secured/ such as //evil.com/phish via getOriginalRestOfPath

**Attack path:** doSecured builds redirect from contextPath plus restOfPath without Util.isSafeToRedirectTo; protocol-relative paths pass through sendRedirect2

**Impact:** Phishing via trusted Jenkins domain redirecting victims to attacker-controlled sites for credential theft

## Open redirect via DirectoryBrowserSupport Host header poisoning

**Severity:** medium

**Location:** core/src/main/java/hudson/model/DirectoryBrowserSupport.java

**Attacker:** Remote attacker who can send HTTP requests with a crafted Host header to Jenkins

**Controlled input:** Host header on directory browse requests where the path does not end with /

**Attack path:** When serving a directory without trailing slash, sendRedirect2 uses req.getRequestURL() which is built from the client-supplied Host header without validation

**Impact:** Phishing via trusted Jenkins domain redirecting victims to attacker-controlled hosts

## Open redirect in doLoginEntry via backslash from parameter bypass

**Severity:** medium

**Location:** core/src/main/java/jenkins/model/Jenkins.java

**Attacker:** Remote attacker who can trick an authenticated Jenkins user into following a crafted login link

**Controlled input:** from query parameter on GET /loginEntry such as /\evil.com/phish

**Attack path:** doLoginEntry checks from.startsWith('/') but not Util.isSafeToRedirectTo; backslash-prefixed paths pass the leading-slash guard and sendRedirect2 follows browser-specific backslash URL handling to external hosts

**Impact:** Phishing via trusted Jenkins domain redirecting victims to attacker-controlled sites for credential theft

## Open redirect in doSecured via backslash OriginalRestOfPath bypass

**Severity:** medium

**Location:** core/src/main/java/jenkins/model/Jenkins.java

**Attacker:** Remote attacker who can trick an authenticated Jenkins user into following a crafted Basic-auth link

**Controlled input:** URL path after /secured/ such as /\evil.com/phish via getOriginalRestOfPath

**Attack path:** doSecured builds redirect from contextPath plus restOfPath without Util.isSafeToRedirectTo; backslash-prefixed paths pass leading-slash guard and sendRedirect2 follows browser-specific backslash URL handling to external hosts

**Impact:** Post-authentication phishing via trusted Jenkins domain redirecting victims to attacker-controlled sites

## CSRF forced logout via unauthenticated GET to /logout

**Severity:** medium

**Location:** core/src/main/java/jenkins/model/Jenkins.java

**Attacker:** Remote attacker who can cause an authenticated Jenkins user to load attacker-controlled content

**Controlled input:** Cross-site GET request to /logout such as img src to jenkins/logout

**Attack path:** doLogout lacks RequirePOST; CrumbFilter validates CSRF only for POST so browser sends victim session cookies and Jenkins invalidates session

**Impact:** Silent forced logout of authenticated users disrupting in-progress work and CI monitoring

## CSRF forced quiet-down via deprecated Stapler doQuietDown overload accepting GET

**Severity:** medium

**Location:** core/src/main/java/jenkins/model/Jenkins.java

**Attacker:** Remote site operator embedding a URL visited by a Jenkins user with MANAGE permission

**Controlled input:** GET /quietDown?block=false&timeout=0

**Attack path:** Deprecated doQuietDown(boolean,int) overload lacks @RequirePOST and delegates via direct Java call bypassing Stapler POST enforcement on the @RequirePOST implementation

**Impact:** Denial of service halting new builds until an admin cancels quiet-down

## Unauthenticated inbound agent name enumeration via WebSocketAgents

**Severity:** medium

**Location:** core/src/main/java/jenkins/agents/WebSocketAgents.java

**Attacker:** Unauthenticated remote client reaching /wsagents

**Controlled input:** Client-Name and Secret headers on POST /wsagents

**Attack path:** JnlpAgentReceiver.DATABASE.exists(agent) is evaluated before secret validation returning 400 no such agent versus 403 incorrect secret enabling enumeration

**Impact:** Information disclosure of valid inbound agent names aiding targeted impersonation attacks
