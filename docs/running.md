# Running Scout

## Quick Start

```bash
./scout-run.sh /path/to/workspace
```

The launcher reads the workspace config, determines which MCP plugins are needed from the listed profiles, registers them, and starts the assessment autonomously.

## Command Reference

```
Usage: scout-run [--dry-run] [--from <step>] /path/to/workspace
```

| Flag | Description |
|------|-------------|
| `--dry-run` | Show what would be done without executing |
| `--from <step>` | Resume from a specific step (see [Resuming an assessment](#resuming-an-assessment)) |
| `-h`, `--help` | Show help |

Valid step names for `--from`: `start`, `preflight`, `credentials`, `ingest`, `plan`, `execute`, `analyze`, `coverage`, `report`

| Environment Variable | Description |
|---------------------|-------------|
| `SCOUT_DEBUG=true` | Write progress to `workspace/scout-debug.log` — findings count, test statuses, heartbeat, evidence files every 30 seconds |
| `CLAUDE_CODE_SUBAGENT_MODEL=haiku` | Override all sub-agent models (useful for fast e2e testing) |
| `MANGO_PATH=/path/to/mango` | Override Mango location if not in `tools/mango/` |

## How It Works

1. Reads `config.md` from the workspace
2. Parses the `## Profiles` section to get profile IDs
3. Reads each profile for its `MCP:` line (e.g., `MCP: mango`)
4. Registers Scout + required MCP plugins with Claude Code
5. Starts Claude Code with `"Run scout assessment at /path/to/workspace"`

Only MCP plugins declared by profiles are loaded — keeps the context window clean.

## Cloning

Mango is a git submodule. Clone with:

```bash
git clone --recursive <scout-repo>
```

Or after a regular clone:

```bash
git submodule update --init
```

## Local Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
pytest                            # Run tests
ruff check src/ tests/            # Lint
```

To register Scout manually:
```bash
claude mcp add scout -- python -m scout.mcp_server
```

Override Mango's location if it's not in `tools/mango/`:
```bash
MANGO_PATH=/path/to/mango ./scout-run.sh /path/to/workspace
```

## How It Runs

The coordinator agent runs as the main Claude Code session via `--plugin-dir` + `--agent scout:scout-coordinator`. It spawns early-check, credentials, planner, testers, and analyst as sub-agents by name. Scout's MCP server is auto-discovered from `.claude-plugin/plugin.json`. Exits naturally via `-p` flag.

```bash
./scout-run.sh /path/to/workspace
```

Tests run in parallel or sequentially depending on the profile's phase annotations. Read-only phases run multiple testers up to the phase's concurrency limit. Active phases run one at a time to ensure clean signal attribution. The config's `Max concurrent testers` setting (in the Scope section) overrides the profile's per-phase limit. A workspace lock file (`.scout.lock`) prevents concurrent assessments on the same workspace.

### Resuming an assessment

If an assessment is interrupted or a phase produces incomplete output, resume without re-running everything:

```bash
# Auto-detect: checks workspace state and resumes from the last incomplete step
./scout-run.sh /path/to/workspace

# Explicit: skip to a specific step
./scout-run.sh /path/to/workspace --from report
./scout-run.sh /path/to/workspace --from analyze
./scout-run.sh /path/to/workspace --from execute
```

Valid step names: `start`, `preflight`, `credentials`, `ingest`, `plan`, `execute`, `analyze`, `coverage`, `report`

Auto-detect checks workspace state in order: credentials.md, test-plan.md, pending findings, classification, report files. It starts from the first missing or incomplete step.

**Same-cluster resume** is fully supported — all workspace state persists on disk. **Cross-cluster resume** (different cluster URL) requires `--from credentials` to re-validate credentials against the new cluster. Cross-cluster resume of findings and evidence is tracked as a future capability (#25).

**Same execution context** — resume should use the same context as the original run (container→container or local→local). Crossing contexts may fail due to file ownership differences.

### Monitoring a running assessment

The coordinator runs as a single Claude Code session. Monitor progress via the workspace:

```bash
# Watch findings as they complete
watch 'grep "^status:" /path/to/workspace/findings/f*.md'

# Follow the journal
tail -f /path/to/workspace/journal.md

# Check the debug log (if SCOUT_DEBUG=true)
tail -f /path/to/workspace/scout-debug.log
```

In a container:
```bash
CID=$(podman ps --filter ancestor=scout --format "{{.ID}}")
podman exec $CID cat /work/journal.md
podman exec $CID cat /work/scout-debug.log
```

### Model selection

Each agent file in `agents/` has YAML frontmatter with a `model` field. The coordinator spawns agents by name and the platform reads model from frontmatter. To change an agent's model, edit the frontmatter — no build or config changes needed.

To override all agent models at once (e.g., for fast e2e testing), set `CLAUDE_CODE_SUBAGENT_MODEL`:

```bash
CLAUDE_CODE_SUBAGENT_MODEL=haiku ./scout-run.sh /path/to/workspace
```

### E2E testing without a cluster

The `e2e` profile validates the full Scout pipeline without external tools or cluster access. It runs 5 tests exercising planner, tester, and analyst (including classification, CVSS, and severity review).

```bash
CLAUDE_CODE_SUBAGENT_MODEL=haiku ./scout-run.sh /path/to/e2e-workspace
```

The e2e workspace config should reference `e2e` in its `## Profiles` section. See `src/scout/profiles/e2e.md`.

## Full Sample Input

The `sample/` directory contains a complete input for assessing the `cluster-logging-operator` on OpenShift. It serves as a reference for building your own workspaces.

### What's included

```
sample/
├── config.md                        # Assessment config (environment, credentials, scope, profiles)
├── admin.kubeconfig                 # Kubeconfig for cluster access (token redacted)
├── pod.yaml                         # OpenShift pod manifest for deploying Scout
└── sast-results/
    ├── beagle--cluster-logging-operator.sarif   # CodeQL findings (SARIF)
    └── neon--findings.sarif                     # Neon findings (SARIF)
```

- **config.md** — Defines the target operator, credentials (admin kubeconfig + two token-based logins), scoping rules, and the `openshift-operator` profile.
- **admin.kubeconfig** — A kubeconfig file for cluster-admin access. Replace the `sha256~REDACTED` token with a valid one.
- **sast-results/** — Placeholder SARIF files. Replace with your own SAST output.
- **pod.yaml** — A Kubernetes pod spec that clones the target repo, fetches SAST results, and runs Scout in a container.

### Adapting for a different target

To assess a different operator or application:

1. Copy `sample/config.md` and update `## Environment` with your target's details
2. Replace or add credentials in `## Credentials`
3. Adjust `## Scope` for your target's namespaces and resources
4. Change `## Profiles` if your target needs a different profile
5. Provide your own SAST results in `sast-results/`
6. If deploying on OpenShift, update `pod.yaml`'s configmap references and init container commands

## Container

Build (requires submodules checked out):
```bash
podman build -f Containerfile -t scout .
```

Run (Vertex AI):
```bash
podman run \
  -e CLAUDE_CODE_USE_VERTEX=1 \
  -e ANTHROPIC_VERTEX_PROJECT_ID=<project-id> \
  -e CLOUD_ML_REGION=global \
  -e GOOGLE_APPLICATION_CREDENTIALS=/home/user/.config/gcloud/application_default_credentials.json \
  -v /path/to/workspace:/workspace:z \
  -v $PWD/.gcloud/application_default_credentials.json:/home/user/.config/gcloud/application_default_credentials.json:ro,z \
  scout /workspace
```

Run (Anthropic API):
```bash
podman run \
  -e ANTHROPIC_API_KEY=<key> \
  -v /path/to/workspace:/workspace:z \
  scout /workspace
```

Credentials are defined in `config.md`. At startup, the credentials agent validates each credential and creates per-credential kubeconfig files at `/tmp/scout/cred-{credential_id}.kubeconfig`. Each tester sets `KUBECONFIG` to its assigned credential's kubeconfig. If a credential references an existing kubeconfig (e.g., `admin: kubeconfig`), mount it into the container via `-e KUBECONFIG=/tmp/scout/.kube/config -v ~/.kube/config:/tmp/scout/.kube/config:ro,z`.

Add `-e SCOUT_DEBUG=true` to write progress to `workspace/scout-debug.log` — logs findings count, test statuses, agent spawns, model selection, and evidence files every 30 seconds.

The `:z` volume flag is required on SELinux-enabled hosts (Fedora, RHEL). The container includes Python, Claude Code, oc CLI, Scout, and Mango.

### OpenShift Deployment

Pass credentials via secrets and config maps:

```yaml
env:
  - name: CLAUDE_CODE_USE_VERTEX
    value: "1"
```

Credentials are supplied in `config.md`, not via the `KUBECONFIG` env var.

---

## Workspace Output

After an assessment completes, the workspace contains:

```
workspace/
├── config.md                  # Input: assessment configuration
├── credentials.md             # Validated credential roster
├── test-plan.md               # Planner's test specifications
├── journal.md                 # Full audit trail (decisions, observations, findings)
├── insights.md                # Cross-test context shared between testers
├── scout-debug.log            # Debug monitor output (if SCOUT_DEBUG=true)
├── findings/
│   ├── f001.md ... f0XX.md    # Individual findings (SAST + planner + tester + analyst)
├── evidence/
│   ├── f001-*-log.md          # Evidence files linked to findings by ID prefix
│   └── f067-*-poc_output.md
├── artifacts/                 # Cached tool outputs shared between testers
│   ├── scan_operator_*.md
│   └── scan_rbac_*.md
└── report/
    ├── report.md              # Human-readable Markdown report
    └── report.sarif           # Machine-readable SARIF 2.1.0
```

## Interpreting Results

### Finding statuses

| Status | Meaning | Action |
|--------|---------|--------|
| `confirmed` | Tester proved the issue exists with evidence | Triage and remediate |
| `false_positive` | Tester disproved the issue at runtime | No action — feeds back to SAST tuning |
| `potential` | Tester couldn't reach a conclusion (scope limitation, tool unavailable, iteration budget exhausted) | Manual review recommended |
| `pending` | Not yet tested | Should not appear in final report — indicates incomplete run |

### Classification

The analyst classifies every confirmed finding:

- **Vulnerability** — directly enables a CIA violation. Has a CVSS 3.1 vector score. Requires remediation.
- **Weakness** — a hardening gap without direct CIA impact (missing resource limits, no probes, writable filesystem without exploitation path). Recommendation, not a requirement.

### Severity

Scout uses Red Hat severity terms:

| Severity | CVSS Range | Meaning |
|----------|-----------|---------|
| Critical | >= 9.0 | Remote unauthenticated compromise, worm-exploitable |
| Important | 7.0 - 8.9 | Easy CIA compromise, authenticated RCE, privilege escalation |
| Moderate | 4.0 - 6.9 | Harder to exploit, mitigated by configuration |
| Low | < 4.0 | Unlikely circumstances, minimal impact |

Risk-based overrides are allowed — the analyst may set a severity that differs from the raw CVSS score when environmental context justifies it (e.g., multi-tenant production with PII). These are documented in the journal.

### Attack chains

Attack chain findings (title starts with "Attack Chain:") show multi-step exploitation paths. Each chain has:
- **Strength** — strong (all steps confirmed), probable (mostly confirmed), possible (includes unconfirmed gaps)
- **Steps** — ordered finding IDs showing how each enables the next
- **Impact** — the end state if fully exploited

### Related findings

When the `related_findings` field is set on a finding, it means the analyst identified other findings that describe the same underlying vulnerability from different sources (e.g., SAST + runtime validation). The report consolidates these into a single entry.

## Troubleshooting

### Assessment appears stalled

Check the debug log heartbeat:
```bash
tail -5 /path/to/workspace/scout-debug.log
```

- `heartbeat: agent-xxx active (15s ago, 55 lines)` — a tester is working, just slow (Mango scans can take 10-20 minutes)
- `heartbeat: agent-xxx idle (1800s since last write)` — potential stall. Check if the container process is still running.

For container runs:
```bash
podman ps --filter name=scout-container --format "{{.Status}}"
```

### Permission errors in container

If the coordinator exits immediately with "I need permission to use the Scout MCP tools":
- The `--settings` permission patterns don't match the tool namespace
- The correct pattern for plugin-discovered tools is `mcp__plugin_scout_scout__*`
- Local runs may work with stale permissions in `.claude.json` that mask this — always test in a container

### Early-check BLOCKED

The early-check agent blocks the assessment when:
- **"no target URL found"** — the config's Environment section has no `https://` URL and the profile requires a network target. Add the target URL to config.md.
- **"target URL is not reachable"** — the URL exists but curl can't reach it. Check network access, VPN, firewall rules.
- **"credential points to different host"** — a credential references a different cluster than the target URL. Fix the credential or target URL.
- **"kubeconfig file not found"** — the kubeconfig path in the config doesn't exist. Check the mount or path.

### Credential agent failures

- **Token expired** — generate fresh tokens with `oc create token <sa> -n <ns> --duration=24h`
- **Kubeconfig not mounted** — for container runs, mount via `-v ~/.kube/config:/tmp/scout/.kube/config:ro,z` and set `-e KUBECONFIG=/tmp/scout/.kube/config`
- **Permission denied on kubeconfig** — container runs as non-root. Copy the kubeconfig with `chmod 644` before mounting.

### Empty journal after startup

If the coordinator starts but the journal stays empty:
- The MCP server may not be discovered. Check that `.claude-plugin/plugin.json` has the `mcpServers` entry and the container has the file at `/opt/scout/.claude-plugin/plugin.json`.
- Check container logs: `podman logs <container-name>` — look for MCP registration errors.
