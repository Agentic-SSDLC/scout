# Scout Development Guide

## Project Overview
Scout is an AI-driven DAST pipeline for Red Hat software. It runs as a Claude Code plugin — Scout provides the profiles, methodology, and tools; Claude Code is the platform. All configuration is markdown. All state lives on the filesystem.

## Build & Run
See [docs/running.md](docs/running.md) for local dev, container, and plugin setup instructions.

## Code Style
- Python 3.10+, src layout (`src/scout/`)
- ruff for linting and formatting: line-length 120, double quotes
- Type hints on public APIs
- Simple dataclasses for internal types (no Pydantic)
- pytest for testing

## Architecture

```
Claude Code (platform — AI runtime)
  ↕
Scout Plugin (profiles + MCP tools)
  ↕ filesystem
Workspace (config.md, findings/, evidence/, journal.md)
```

- **MCP Server** (`src/scout/mcp_server.py`) — Atomic tools: workspace management, config reading, scope checking, finding CRUD, evidence capture, journal read/write
- **Workspace Manager** (`src/scout/workspace.py`) — Filesystem operations and data types (`Finding`, `WorkspaceStatus`): workspace creation, finding read/write as markdown, evidence storage, journal append, status computation
- **Ingestion** (`src/scout/ingestion/`) — SAST result parsers (Phase 1)
- **Execution** (`src/scout/execution/`) — Reserved for future container-sandboxed PoC execution (Phase 4)
- **Analysis** (`src/scout/analysis/`) — Finding correlation, attack chain identification (Phase 5)
- **Reporting** (`agents/reporter.md`) — Self-contained report generation in Markdown and SARIF (Phase 6)
- **Tools** (`src/scout/tools/`) — External tool integration (Phase 2)
- **Agents** (`agents/`) — Agent skills as markdown with frontmatter (name, model): coordinator (pipeline orchestration), early-check (pre-flight validation), planner (test plan generation), tester (single-test ReAct validation), analyst (attack chains, classification, CVSS, severity review), credentials (credential validation)

## Key Decisions

**Claude Code is the platform, Scout is the app.** Scout provides profiles, methodology, and MCP tools. Claude Code provides the AI runtime. `start_assessment` is the single entry point — it validates config, loads profiles, and returns assessment context.

**Coordinator pattern.** The coordinator agent runs as the main Claude Code session via `--plugin-dir` + `--agent scout:scout-coordinator` + `-p`. It spawns early-check, credentials, planner, testers, and analyst as sub-agents by name. Scout's MCP server is declared in `.claude-plugin/plugin.json` and auto-discovered by `--plugin-dir`.

**One fresh tester per test, parallel or sequential by phase.** The profile's methodology phases declare execution mode: `parallel(N)` for read-only phases, `sequential` for active phases that require signal observation. The config's `Max concurrent testers` setting overrides the profile's limit. Sequential phases use signal observation (e.g., `k8s_mark`/`k8s_collect`) to capture out-of-band effects.

**Cross-test context via insights.md.** Each tester reads `insights.md` before testing and appends key insights after completing — confirmed access levels, missing controls, discovered attack surface. The analyst also reads insights for chain analysis. This replaces live agent communication with a reliable workspace-based mechanism.

**Agents are markdown skills** in `agents/` with YAML frontmatter (name, model). The `model` field controls which model each agent runs on. The coordinator spawns agents by name (e.g., "Spawn: **scout-tester**"). Agents: coordinator (orchestrates the pipeline, sonnet), early-check (pre-flight validation — target URL presence, liveness, credential URL consistency, sonnet), credentials (validates credentials and creates per-credential kubeconfigs, opus), planner (designs tests, opus), tester (validates findings via ReAct loop, opus), analyst (attack chains, vulnerability/weakness classification, CVSS scoring, severity review, opus), reporter (compiles self-contained Markdown and SARIF reports, sonnet).

**Single config file.** All assessment configuration (environment, scope, profiles, notes) lives in one `config.md` with `## sections`. `validate_config` checks required sections are present and non-empty.

## Tool Integration

See `docs/tool-integration.md` for the full guide on adding tools. Two models:

- **Co-loaded MCP plugin** (Mango) — tool runs as its own Claude Code plugin. Integration is through profile instructions, not wrapper code. Claude uses both tool sets directly.
- **CLI wrapper** (nmap, oc) — tool runs via subprocess. Wrapper in `src/scout/tools/`, MCP tools to invoke it.

### Mango

Mango is at `github.com/Agentic-SSDLC/mango`. First integrated tool — K8s/OpenShift security assessment with 17+ scanner modules.

**Setup:** `claude mcp add mango -- python /path/to/mcp_server.py` — loads alongside Scout.

**Integration:** The OpenShift operator profile (`src/scout/profiles/openshift-operator.md`) describes what to test. The MCP server instructions guide how to route tool results into Scout's workspace. No Python code in Scout wraps Mango — the profile is the integration.

## MR Requirements

Every MR that changes `scout-run.sh`, `plugin.json`, agent files, or MCP server code MUST include a **container e2e run** (not just a dry-run or local run). Local runs can pass with stale permission grants in `.claude.json` — container runs start clean and will catch permission namespace mismatches, missing files, and plugin discovery failures.

Minimum checklist for MRs touching execution infrastructure:
- `pytest` passes
- `ruff check` clean
- Container builds (`podman build`)
- Container e2e completes with exit code 0 (e2e profile, `CLAUDE_CODE_SUBAGENT_MODEL=haiku`)

## Safety Rules
- All security-sensitive operations MUST check scope before execution
- PoC execution MUST be container-sandboxed
- Credentials MUST NOT be logged or included in evidence without redaction
- The ReAct validation loop MUST have a configurable iteration limit

## Phase Dependencies

Phases that can be parallelized:
- Phase 1 (Ingestion) and Phase 2 (Tool Integration) are independent
- Phase 5 (Analysis) and Phase 6 (Reporting) can overlap once findings are confirmed

Sequential dependencies:
- Phase 0 (Foundation) must complete before any other phase
- Phase 3 (Planning) requires Phase 1 + Phase 2
- Phase 4 (Execution) requires Phase 3
- Phase 7 (Hardening) requires all other phases
