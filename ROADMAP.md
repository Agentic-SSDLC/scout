# Scout — AI-Driven Dynamic Application Security Testing Pipeline

## Vision

Scout is an AI-driven DAST pipeline for the software Red Hat creates, curates, and ships — OpenShift operators, web applications, RHEL, and everything that runs on top of it. It runs in a container, either as part of quality assurance pipelines or on-demand before a product is released.

Scout is not a penetration test. It does not replace the judgment, creativity, and adversarial thinking of a human tester. It is a set of automated security tests — domain-aware, informed by expert knowledge, and powered by AI — that tests with intent rather than by exhaustion.

What makes Scout different from existing AI security pipelines is what it has access to: **source code, application logs, SAST results, and expert domain knowledge**. Rather than throwing payloads at the wall, Scout cross-references static analysis findings against the live target to verify whether they are exploitable in practice, follows execution paths through source code using runtime signals, and selects tests that are meaningful for the specific type of system under assessment.

Scout runs as a **Claude Code plugin** — skills (text instructions and profiles) that encode testing methodology, plus MCP tools that provide the capabilities. Claude Code is the platform; Scout is the application.

---

## Architecture

See `docs/architecture.md` for diagrams. Key design decisions:

- **Scout is a Claude Code plugin** (skills + profiles + MCP tools). Claude Code is the platform, Scout is the app. Follows the same `--plugin-dir` + `--agent` pattern as the companion project Neon.
- **Single `config.md`** per workspace with required Environment, Scope, and Profile sections. `validate_config` checks completeness. `check_scope` returns only the scope section.
- **State is the filesystem.** Findings are markdown files, evidence is stored as files, journal is append-only markdown.
- **Profiles describe methodology, not tool names.** Claude discovers available tools at session start. Profiles list what to test and why.
- **Testing signals** use a mark/collect pattern to observe out-of-band K8s signals (pod logs, events, pod health) during active testing.
- **Journal verbosity** is configurable: `actions` (auto-logged only) or `reasoning` (full thinking at each decision point).

---

## Inputs and Outputs

### Required Inputs (all in `config.md`)
- **Credentials** at different privilege levels for the system under test
- **Endpoints** or target identifiers (Scout discovers what services are running)
- **Scoping rules** defining what should and should not be touched
- **SAST results** to verify against the live target (Neon results repo or SARIF files)
- **Source code** path for the system under test (Claude reads files directly)
- **Profile(s)** identifying the environment type and testing methodology

### Optional Inputs
- **Notes** — areas of concern, prior incidents, specific hypotheses
- **Application logs** from the running target
- **Previous assessment results** (for differential analysis)

### Outputs
- **Findings** — validated security issues with evidence, classified as vulnerabilities (CVSS scored) or weaknesses
- **Attack chains** — multi-step exploitation paths connecting individual findings
- **Testing journal** — complete record of what was tested, what was skipped, and reasoning

---

## Implementation Status

### Phase 0: Foundation — DONE

- Workspace manager (`src/scout/workspace.py`) — finding CRUD with classification and CVSS fields, evidence storage, journal, config validation
- MCP server (`src/scout/mcp_server.py`) — workspace management, config reading/validation, scope checking, finding CRUD with inline evidence, journal, profile loading. Declared in `.claude-plugin/plugin.json` for auto-discovery.
- Single `config.md` with required sections (Environment, Scope, Profile) and optional Notes
- Agents directory (`agents/`) — Claude Code agent skills as markdown with frontmatter (name, model)
- Atomic finding ID generation (`os.O_CREAT | os.O_EXCL`) and locked journal appends (`fcntl.flock`) for concurrency safety
- Containerfile, example config, 125 tests

### Phase 1: Ingestion — DONE

- SARIF parser (`src/scout/ingestion/sarif.py`) — universal baseline covering Semgrep, CodeQL, Checkov, Beagle, and any SARIF-compliant tool. Handles multi-run files, CWE extraction, severity mapping, deduplication.
- Beagle variant deduplication — rule variants at the same location are merged, keeping the most detailed description.
- `ingest_sarif` MCP tool with error handling

### Phase 2: Environment, Scope & Profiles — PARTIALLY DONE

**Done:**
- Single config.md with validation (Environment, Scope, Profile required; duplicate/ambiguity detection)
- OpenShift operator profile — methodology-first, Mango capability hints, phase annotations (parallel/sequential)
- Profile system — `list_available_profiles`, `load_profiles` from config
- Mango integration — co-loaded MCP plugin, dynamically injected into plugin.json by the launcher
- Tool integration guide (`docs/tool-integration.md`) — MCP plugin and CLI models, maintenance procedure
- Config guide (`docs/config-guide.md`)
- Testing signals — mark/collect pattern for K8s signals (`src/scout/tools/k8s_signals.py`)

**Remaining:**
- Additional profiles: web application (on branch, needs merge), RHEL/system-level (#10)

### Phase 3: Planning Engine — DONE

Implemented as a **planner agent skill** (`agents/planner.md`). The planner:
- Reads the profile as its primary source — every attack surface area, methodology phase, and coverage criterion drives test design
- Designs tests for all profile areas regardless of SAST coverage
- Enriches tests with SAST findings where they exist, designing live-validation steps
- Creates a finding (via `add_finding`, source="planner") for each planned test
- Writes a structured `test-plan.md` with full test specifications
- Tracks coverage against the profile's criteria with a coverage matrix

### Phase 4: Execution Engine — DONE

Coordinator agent (`agents/scout-coordinator.md`, sonnet) runs as the main session via `--plugin-dir` + `--agent`. Spawns planner, testers, and analyst as sub-agents by name. Parallel phases via multiple Agent calls in one message. Natural exit via `-p` flag.

Agents:
- **Credentials** (`agents/credentials.md`, opus) — validates credentials from config.md, creates per-credential kubeconfig files, writes roster to `credentials.md`.
- **Tester** (`agents/tester.md`, opus) — fresh tester per test with clean context window. Reads `insights.md` for cross-test context, writes insights after testing. Runs a ReAct loop (Reason→Act→Observe→Classify), captures evidence, classifies the finding.

Key design decisions:
- Phase-based parallel/sequential execution — profile phases declare `parallel(N)` or `sequential`
- Three-outcome classification: confirmed, invalidated, could-not-confirm (with specific reason)
- Max iterations configurable via config.md Scope section (default 3)
- Model selection via agent frontmatter

### Phase 5: Analysis & Attack Chains — DONE

Implemented as an **analyst agent skill** (`agents/analyst.md`). The analyst:
- Decomposes evidence from all findings (including false positives) to extract weaknesses not captured by testers
- Builds multi-step chains where each step is grounded in confirmed findings with evidence
- Classifies chains by strength (strong/probable/possible) and ranks by impact
- Classifies every confirmed finding as **vulnerability** (direct CIA impact) or **weakness** (hardening gap)
- Reviews severities against Red Hat classification (Critical/Important/Moderate/Low) with risk-based overrides
- Assigns CVSS 3.1 vector strings to all vulnerability-classified findings
- Creates chain findings (source="analyst") and logs coverage assessment

### Phase 6: Reporting — DONE

**Goal:** Compile workspace state into structured, self-contained reports.

Reporter agent (`agents/reporter.md`, sonnet) reads the workspace filesystem directly — finding files, evidence files, config, journal — and produces two consolidated reports in `report/`:

- `report.md` — self-contained Markdown with executive summary, attack chains (with clickable finding links), combined findings section (vulnerabilities and weaknesses with type, severity, CVSS, CWE, reproduction steps, and embedded evidence), and coverage assessment
- `report.sarif` — SARIF 2.1.0 with individual findings as results and attack chains as results with `ruleId: "scout/attack-chain"` and chain metadata in `properties`

Key design decisions:
- Reports are self-contained — evidence is embedded inline, not referenced by filename
- Each finding includes a "How to Reproduce" section with step-by-step instructions
- Attack chain steps link to individual findings via markdown anchors
- No Python reporting module — the agent reads markdown files directly and composes reports

### Phase 7: Hardening & Documentation

**Goal:** Production-ready quality and documentation.

**Done:**
- Container packaging — Containerfile with coordinator pattern, plugin.json auto-discovery
- Parallel execution — profile phases declare parallel(N) or sequential
- Cross-test context — testers write insights to `insights.md`
- E2E test profile — 5-test profile exercises full pipeline
- Live cluster validation — 88-finding assessment against cluster-logging-operator

**Remaining:**
- Coordinator skips emergent findings (#21) — testers' discovered findings never get tested
- Insights duplication (#22) — testers restate facts already in insights.md
- Safety guardrails audit
- Profile authoring guide
- Assessment workflow guide
- Test plan redundancy — testers don't read test-plan.md, consider eliminating to save tokens
- Tools registry — replace bash case/JSON construction with a declarative registry

**Future (not blocking):**
- Cross-tool deduplication (#17) — same CWE + same location from different tools
- Shared scan results via workspace artifacts — recon phase testers cache results for later phases
- Tester-analyst communication — keep testers alive for analyst queries

---

## Technology Stack

| Component | Technology |
|---|---|
| Language | Python 3.10+ |
| MCP Server | FastMCP |
| Linting | ruff (line-length 120, double quotes) |
| Testing | pytest |
| Container runtime | Podman / Docker |
| Configuration | Markdown (single config.md) |
| Output formats | Markdown, JSON, SARIF |

## Key Dependencies

- `mcp` / `fastmcp` — MCP server framework

---

## Integration Points

### Mango
- **Status:** First integrated tool, co-loaded as Claude Code MCP plugin
- **Integration model:** Profiles describe methodology, Claude discovers Mango's tools at session start. Launcher injects Mango into plugin.json when profile requires it, restores on exit.
- **Capabilities:** K8s/OpenShift pod security, RBAC analysis, network policy, active recon, operator blast radius, attack path chaining, persistence testing
- **Profile:** `openshift-operator` — methodology-first with Mango capability hints

### Future Tools
Domain-specific tools following the Mango model. See `docs/tool-integration.md` for how to add tools (MCP plugin or CLI wrapper).
