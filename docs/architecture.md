# Scout Architecture

## System Architecture

Scout is a Claude Code plugin: **skills** (text instructions + profiles that guide testing methodology) + **MCP tools** (capabilities for managing assessment state). Claude Code is the platform — Scout is the application running on it.

```mermaid
graph TB
    USER[Operator] <-->|conversation| CC[Claude Code]

    subgraph SCOUT_PLUGIN [Scout Plugin]
        SKILLS[Skills & Profiles]
        MCP[MCP Tools]
    end

    CC <--> SCOUT_PLUGIN
    CC <-->|MCP protocol| MANGO[Mango]
    CC <-->|MCP protocol| FUTURE[Future Tools...]

    MCP <-->|filesystem| WS[Workspace Directory]

    subgraph WS [Workspace on Disk]
        direction TB
        CONFIG[config.md]
        CREDS_F[credentials.md]
        PLAN_F[test-plan.md]
        FIND[findings/]
        EV[evidence/]
        ART[artifacts/]
        JRN[journal.md]
        INS[insights.md]
        RPT[report/]
    end

    style CC fill:#6a4,color:#fff
    style SCOUT_PLUGIN fill:#47a,color:#fff
    style SKILLS fill:#5ae,color:#fff
    style MCP fill:#38d,color:#fff
    style MANGO fill:#a74,color:#fff
    style FUTURE fill:#888,color:#fff
```

**Scout provides the intelligence.** Profiles encode domain expertise. Skills guide Claude through testing methodology. MCP tools give it the capabilities to manage findings, evidence, and the testing journal.

**Claude Code is the platform.** It provides the AI reasoning, the conversation interface, and the runtime for Scout's skills and tools — the way Kubernetes provides the runtime for a cloud-native app.

**State is the filesystem.** All assessment state lives in a workspace directory: configs are markdown documents, findings are individual markdown files, evidence is stored as files, and the journal is an append-only markdown log.

## MCP Tools

Scout exposes atomic capability tools. Mechanical actions (evidence capture, journal logging) are handled automatically by the tools that trigger them.

```mermaid
graph LR
    subgraph Workspace
        IW[init_workspace]
        LW[load_workspace]
        GS[get_status]
        SA[start_assessment]
    end

    subgraph Config
        RC[read_config]
        CS[check_scope]
    end

    subgraph Findings
        AF[add_finding]
        LF[list_findings]
        GF[get_finding]
        UF[update_finding]
    end

    subgraph Ingestion
        IS[ingest_sarif]
        ISD[ingest_sarif_directory]
    end

    subgraph IO
        LJ[log_journal]
        RJ[read_journal]
        WF[write_file]
    end

    style Workspace fill:#e8f4e8
    style Config fill:#e8e8f4
    style Findings fill:#f4e8e8
    style Ingestion fill:#f4f0e8
    style IO fill:#f0e8f4
```

Evidence is saved through `update_finding` (inline for simple cases) or as shared files in `evidence/` that multiple findings can reference (for attack chains). The journal auto-logs mechanical actions; `log_journal` is for decisions and reasoning. `write_file` writes workspace-relative files (used by the reporter for reports, testers for artifacts).

## Assessment Workflow

```mermaid
flowchart TB
    START([Start]) --> ASSESS[start_assessment — validate config.md, load profiles]
    ASSESS --> PREFLIGHT[Spawn early-check sub-agent — target liveness, credential URL consistency]
    PREFLIGHT --> CREDS[Spawn credentials sub-agent — validate and create kubeconfigs]
    CREDS --> INGEST[Ingest SAST results]
    INGEST --> PLAN[Spawn planner sub-agent — opus]

    subgraph EXECUTE [For each phase — parallel or sequential per profile]
        direction TB
        PHASE{Phase mode?}
        PHASE -->|parallel| BATCH[Spawn batch of tester sub-agents]
        PHASE -->|sequential| SINGLE[Spawn one tester sub-agent]
        BATCH --> INSIGHTS_B[Testers write insights.md]
        SINGLE --> INSIGHTS_S[Tester writes insights.md]
        INSIGHTS_B --> NEXT{More tests in phase?}
        INSIGHTS_S --> NEXT
        NEXT -->|Yes| PHASE
        NEXT -->|No| NEXT_P{More phases?}
        NEXT_P -->|Yes| PHASE
        NEXT_P -->|No| EXEC_DONE[All tests complete]
    end

    PLAN --> EXECUTE
    EXECUTE --> ANALYZE[Spawn analyst sub-agent — opus]
    ANALYZE --> COVERAGE[Check coverage against profile criteria]
    COVERAGE --> REPORT[Spawn reporter sub-agent — sonnet]
    REPORT --> DONE([Reports generated + exit])

    style START fill:#2a9,color:#fff
    style DONE fill:#2a9,color:#fff
    style EXECUTE fill:#f0f0f8
```

## Agents and Model Selection

Each agent file has YAML frontmatter with a `model` field. The coordinator spawns agents by name (e.g., "Spawn: **scout-tester**") and the platform reads model from frontmatter.

| Agent | Model | Role |
|---|---|---|
| Coordinator | sonnet | Orchestrates the pipeline, spawns all other agents |
| Early Check | sonnet | Pre-flight validation: target URL presence, liveness (curl), credential URL consistency |
| Credentials | opus | Validates credentials, creates per-credential kubeconfigs |
| Planner | opus | Designs tests from profile + SAST findings |
| Tester | opus | Validates findings via ReAct loop, writes insights |
| Analyst | opus | Attack chains, vulnerability/weakness classification, CVSS scoring, severity review |
| Reporter | sonnet | Compiles self-contained Markdown and SARIF reports from workspace state |

Each tester gets a fresh context window as a sub-agent. For parallel phases, testers run in batches up to the phase's concurrency limit (e.g., `parallel(3)` means up to 3 at a time). For sequential phases, one tester at a time. The config's `Max concurrent testers` setting overrides the profile's per-phase limit.

Testers share cross-test context via `insights.md` — each tester reads it before testing and appends key insights after completing. Testers also cache expensive tool outputs to `artifacts/` so subsequent testers skip redundant scans. The analyst reads insights.md for chain analysis, classifies each finding as vulnerability or weakness, assigns CVSS 3.1 scores, normalizes severities to Red Hat terms, and consolidates related findings via the `related_findings` field. A workspace lock file (`.scout.lock`) prevents concurrent assessments on the same workspace.

The coordinator supports resuming assessments — it auto-detects workspace state and skips completed steps, or accepts `--from <step>` to re-run a specific phase.

## Finding Validation (ReAct Loop)

Every finding goes through a Reason→Act→Observe loop before it can enter the report. This is what separates Scout from a scanner that just flags issues — Scout proves them.

```mermaid
stateDiagram-v2
    [*] --> Pending: Finding created by planner

    Pending --> Reason: Tester spawned
    Reason --> Act: Execute test step
    Act --> Observe: Check response + signals
    Observe --> Reason: Inconclusive — try different approach

    Observe --> Confirmed: Proven exploitable
    Observe --> Invalidated: Disproven
    Observe --> CouldNotConfirm: Budget exhausted or blocked

    Confirmed --> Report: Main report
    Invalidated --> SastFeedback: Tune upstream tools
    CouldNotConfirm --> Report: With specific reason
```

## Profiles

Profiles encode what a security expert would know about testing a specific type of system. They are markdown documents that guide Scout's testing methodology.

```mermaid
graph TB
    subgraph Profiles
        OP[OpenShift Operator]
        WA[Web Application]
        RHEL[RHEL System]
        CUSTOM[Custom...]
    end

    OP --> |selects| MANGO_T[Mango tools]
    OP --> |focuses on| K8S[RBAC, CRDs, webhooks, container security]

    WA --> |focuses on| WEB[Injection, auth, sessions, API security]

    RHEL --> |focuses on| SYS[Privilege boundaries, services, kernel]

    style OP fill:#a74,color:#fff
    style WA fill:#47a,color:#fff
    style RHEL fill:#4a7,color:#fff
    style CUSTOM fill:#888,color:#fff
```
