# Integrated Tools

Reference for tools currently integrated with Scout. For how to add new tools, see [tool-integration.md](tool-integration.md).

## Mango (MCP Plugin)

K8s/OpenShift security assessment with 17+ scanner modules.

**Repository:** `github.com/Agentic-SSDLC/mango`

**Profile:** `openshift-operator` — describes what to test and when to use Mango's capabilities, without referencing specific tool names. The profile stays current as Mango adds or changes tools.

No Python code in Scout wraps Mango — the profile is the integration.

## Plum (MCP Plugin)

Web application security testing transport tools — HTTP requests with credential management, browser automation via Playwright, WebSocket connect/send/fuzz, security header and TLS scanning, rate limiting detection, and OOB callback server.

**Repository:** `github.com/Agentic-SSDLC/plum`

**Profile:** `web-application` — references Plum transport tools for HTTP probing, browser automation, WebSocket testing, blind vulnerability testing, and evidence capture. Testing logic (access control, IDOR, auth bypass) is driven by the AI tester composing transport tools.

### Tool Groups

All groups are loaded by default. Use the `PLUM_TOOLS` env var to restrict to a subset if needed.

| Group | Tools | Purpose |
|-------|-------|---------|
| `http` | http_request, http_request_sequence, check_cors, check_auth | HTTP request execution with credential management |
| `browser` | browser_navigate, browser_click, browser_fill, browser_submit_form, browser_screenshot, browser_get_cookies, browser_set_cookies, browser_execute_js, browser_get_page_source, browser_close | Playwright browser automation for client-side testing and screenshot evidence |
| `websocket` | ws_connect, ws_send, ws_fuzz, ws_close | WebSocket connect, send, fuzz, and close |
| `headers` | scan_tls | TLS configuration probing |
| `ratelimit` | test_rate_limit | Rate limiting detection |
| `oob` | oob_url, oob_retrieve_results, oob_status, oob_disconnect | OOB callback client for blind vulnerability testing (connects to pre-deployed interactsh via PLUM_OOB_URL/PLUM_OOB_TOKEN) |
| `jwt` | jwt_decode, jwt_encode | JWT decoding, encoding, and manipulation for auth testing |

### Environment Variables

| Variable | Required | Purpose |
|----------|----------|---------|
| `PLUM_TOOLS` | No (defaults to all) | Comma-separated tool groups to register |
| `TARGET_URL` | Yes (for http group) | Base URL of the target application |
| `PLUM_SCREENSHOT_DIR` | No (default: /tmp/plum/screenshots) | Where browser screenshots are saved |
| `PLUM_SCOPE_INCLUDE` | No | Comma-separated domain patterns to allow (e.g., `*.example.com`) |
| `PLUM_SCOPE_EXCLUDE` | No | Comma-separated domain patterns to block |
| `PLUM_DRY_RUN` | No | Set to `1` to preview requests without sending |
| `PLUM_REQUEST_LOG` | No (default: /tmp/plum/request-log.jsonl) | Audit log of all requests |

### Prerequisites

- Playwright requires Chromium — install via `playwright install chromium` after installing the package
- WebSocket testing requires the `websockets` package
- Scout's `scout-run.sh` sets `PLUM_SCREENSHOT_DIR` to the workspace evidence directory so screenshots land alongside other evidence

## oc (CLI Wrapper)

OpenShift CLI wrapper in `src/scout/tools/oc.py`:
- `oc_exec(*args)` — general command runner with timeout
- `login(server, credential_id, ...)` — authenticate and store kubeconfig
- `whoami(credential_id)` — check identity
- `derive_role(credential_id)` — classify credential privilege level

MCP tools: `oc_login`, `oc_whoami`, `oc_derive_role`.
