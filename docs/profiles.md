# Testing Profiles

## What Profiles Are

A testing profile is a static Markdown document that encodes expert domain knowledge for a specific environment type (e.g., OpenShift operators, web applications, RHEL systems). Profiles are curated by the Scout team and shipped inside the Scout container at `src/scout/profiles/`.

Profiles are written **for LLM consumption**. They are not parsed into Python data structures. The LLM reads the raw Markdown and reasons about it to produce concrete, domain-aware security tests. This keeps the Python layer minimal and lets profiles express nuance that structured models cannot.

## How Profiles Flow Through the System

```
User lists profile IDs in config.md (## Profiles section)
        │
        ▼
load_profiles reads the list, resolves each ID
to src/scout/profiles/{id}.md
        │
        ▼
Profile content is returned to Claude Code,
which holds it in conversation context
        │
        ▼
Claude reads the methodology and uses it to
plan tests, select tools, and evaluate findings
```

## Profile Format

Profiles are pure Markdown — no YAML frontmatter, no structured metadata. The first line is a heading with the profile name. The second paragraph serves as the one-line description returned by `list_available_profiles`.

After the description paragraph, include an `MCP:` line listing MCP plugins this profile requires (comma-separated). The launcher uses this to register only the needed plugins, keeping the context window clean. CLI tools (oc, nmap) are installed in the container and don't need listing here. Example: `MCP: mango`

### Required Sections

Each profile should include these sections (in this order):

#### Overview
What this environment type is, what makes it distinct, and the high-level threat model. Mention the primary tool for this environment type if one exists (e.g., Mango for OpenShift operators).

#### Attack Surface
Where to look and why. Written as expert reasoning, not a flat list — e.g., "An operator's RBAC permissions define its blast radius because a compromised operator inherits every permission it holds."

#### Normal vs. Concerning Behavior
Contrastive patterns that help the LLM distinguish expected from suspicious configurations. E.g., "A well-configured operator requests only namespace-scoped permissions; cluster-wide `*` verbs on secrets is a red flag."

#### Assessment Methodology
How to approach testing, structured as phases (e.g., reconnaissance → targeted analysis → active validation → cross-referencing). For simple tools, describe goals and let Claude discover the tools. For complex tools with many functions, include specific tool references to guide efficient usage (see Authoring Guidelines). Methodology should instruct Claude to cross-reference findings across sources (SAST + runtime, logs + source code).

Each phase heading declares its execution mode and concurrency limit:
- `### Phase Name — parallel(N)` — up to N testers run simultaneously
- `### Phase Name — parallel` — up to 2 testers (default)
- `### Phase Name — sequential` — one tester at a time

Use `sequential` for phases that modify the target and require an observation cycle (e.g., active validation with `k8s_mark`/`k8s_collect`). Use `parallel` for read-only phases. The config's `Max concurrent testers` setting overrides the profile's per-phase limit for a specific environment.

Active validation should execute live by default, not dry-run, unless the scope config says otherwise. Any phase that modifies the target should specify the observation pattern (snapshot → act → capture) and which tools implement it.

#### Coverage Criteria
What constitutes an adequate assessment. A checklist of areas that should be covered — used to determine when the assessment is complete and to identify gaps.

## MCP Interface

### `list_available_profiles`
Returns available profile IDs and their one-line descriptions.

### `load_profiles`
Reads the profile IDs listed in `config.md`'s `## Profiles` section. Loads each one from Scout's built-in profiles and returns the combined content. Journals each profile load.

## Python Layer

The profile system is minimal Python in `src/scout/profiles/__init__.py`:

- `PROFILES_DIR` — path to the `.md` files (resolved relative to the package)
- `load_profile(profile_id: str) -> str` — resolves `{id}.md`, reads it, returns content. Raises a clear error listing available profiles if the ID doesn't match.
- `list_profiles() -> list[tuple[str, str]]` — globs `*.md`, returns `(id, first_line_description)` pairs.

## Authoring Guidelines

### Tool references: match the tool complexity

How much tool specificity a profile needs depends on the tool's complexity:

**Simple tools (< 20 functions)** — capability hints are sufficient. The tester discovers the right tool from the hint. Example (openshift-operator profile with Mango, ~15 tools):
> Mango is the primary tool for OpenShift operator assessments — it provides specialized scanning, active reconnaissance, attack path validation...

**Complex tools (40+ functions across multiple groups)** — specific tool references in the methodology help testers use the right tools in the right sequence without wasting turns on discovery. Example (web-application profile with Plum, 40+ tools):
> Use `tool_browser_fill` to inject payloads, submit via `tool_browser_click`, then verify execution with `tool_browser_execute_js` and `tool_browser_screenshot`

The key principle: the profile should give testers enough guidance to work efficiently. For simple tools, hints are enough. For complex tools with multi-step sequences, explicit references save significant time.

### Tool-specific setup belongs in the profile, not the tester

If an external tool needs credential setup before testing, put the instruction in the profile — not in the shared tester agent. This keeps the tester profile-agnostic.

**Example** (from openshift-operator profile):
> **Tester setup:** Before testing, call `set_kubeconfig("/tmp/scout/cred-{credential_id}.kubeconfig")` so Mango uses the correct credential.

The planner reads this and includes it in each test's procedure. The tester follows the procedure without needing to know about profiles.

### The planner→tester contract

Everything the tester needs comes from the planner's test specification. Profiles should NOT instruct testers to read the profile directly. If something needs to reach the tester (tool setup, evidence requirements, observation patterns), put it in the profile's methodology so the planner includes it in the test procedure.

### Coverage criteria should map to standards

Map coverage criteria to established security standards where applicable:
- **Web applications** — OWASP Top 10, OWASP WSTG sections
- **RHEL/Linux** — CIS Benchmarks, DISA STIG
- **Kubernetes/OpenShift** — CIS Kubernetes Benchmark, NSA Kubernetes Hardening Guide

This makes coverage assessment meaningful and gives testers a shared reference point. Use the standard's section IDs when practical (e.g., "WSTG-ATHN" for authentication testing).

### Source code and SAST should be optional

Profiles should work without source code or SAST results — those enrich tests but shouldn't be required. A web app assessment without source still tests authentication, authorization, injection, and configuration. Note what changes without source so operators understand the coverage tradeoff.

### What NOT to put in a profile

- **New agent types** — profiles don't add agents to the pipeline. If you need a validator, reviewer, or other agent, that's an architecture discussion, not a profile change.
- **Coordinator workflow changes** — non-blocking phases, async polling, tool discovery steps. These are coordinator capabilities, not profile content.
- **Tester agent modifications** — profiles don't change how the tester works. They change what the planner tells the tester to do.

## What Profiles Are Not

- **Not user-customizable.** Profiles are curated by the Scout team. Users select from available profiles; they do not provide their own.
- **Not configuration files.** They don't set parameters, toggle features, or control execution flow through structured fields. They provide knowledge.
- **Not tool-agnostic when specificity helps.** Simple tools need only capability hints. Complex tools (40+ functions) benefit from specific tool references in the methodology to guide testers efficiently. See "Authoring Guidelines" above.
- **Not architecture changes.** Profiles don't modify agent behavior, add pipeline steps, or change the coordinator's workflow.
