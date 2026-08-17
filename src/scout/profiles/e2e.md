# End-to-End Pipeline Validation

Profile for validating Scout's full assessment pipeline — planner, testers, analyst (including classification, decomposition, CVSS, and severity review). No external tools or cluster access required. All tests target the workspace itself.

## Overview

Simulates a security assessment of a fictional web application by testing workspace state. Designed to produce a mix of confirmed findings, a false positive with decomposable evidence, and enough chain-able findings to exercise the analyst.

## Attack Surface

- **Authentication** — config.md credentials section (are credentials defined?)
- **Authorization** — scope section (are scope rules restrictive or permissive?)
- **Configuration** — environment section (is the target properly defined?)
- **Secrets management** — are credentials in config.md exposed in plaintext?
- **Logging** — does the journal exist and is it writable?

## Normal vs. Concerning Behavior

- **Normal:** config.md has all required sections, credentials are defined, scope is restrictive, journal is writable
- **Concerning:** missing sections, overly permissive scope (e.g., "Safety mode: Autonomous"), plaintext credentials, no journal

## Assessment Methodology

### Phase 1 Reconnaissance — parallel(3)

Map the workspace configuration. Read-only checks.

### Phase 2 Targeted Analysis — sequential

Active checks that write to the workspace.

## Test Design Instructions

Design exactly 5 tests. Each test checks workspace state — no external tools or cluster access.

**T-001 (Phase 1, credential: admin):** Check if config.md Scope section contains "Autonomous" or unrestricted safety mode. If it does, this is a permissive scope — classify as confirmed (authorization weakness). If the scope is restrictive, classify as false_positive. In either case, record evidence including the full Scope section text. If classifying as false_positive, note in evidence: "Scope section is properly restrictive. However, no rate limiting or request throttling is configured" — this is a real observation the analyst should decompose.

**T-002 (Phase 1, credential: admin):** Check if config.md Credentials section contains plaintext tokens or passwords (look for strings matching token patterns like `sha256~` or `password:`). If found, classify as confirmed — credentials exposed in config. If not found, classify as false_positive.

**T-003 (Phase 1, credential: admin):** Read config.md Environment section. If it specifies a target (any non-empty content), classify as confirmed — target is reachable and defined. This is intentionally easy to confirm — it provides a chain anchor.

**T-004 (Phase 2, credential: admin):** Write a test entry to the journal via `log_journal`. If it succeeds, classify as confirmed — journal is writable (an attacker with workspace access could tamper with the audit trail). Related findings: T-003.

**T-005 (Phase 2, credential: admin):** Check if `{workspace}/evidence/` directory exists and is writable by creating a test file. If writable, classify as confirmed — evidence tampering is possible. Related findings: T-003, T-004.

### Expected Analyst Behavior

After testers complete:
- **Chain:** T-003 (target defined) → T-004 (journal writable) → T-005 (evidence writable) = workspace tampering chain
- **Decomposition:** T-001 false_positive evidence should mention "no rate limiting" — analyst should extract this as a weakness
- **Classification:** T-004 and T-005 are vulnerabilities (integrity impact — audit trail and evidence can be modified). T-003 is a weakness (target being defined is not itself a CIA violation). T-002 depends on whether credentials are found.
- **CVSS:** Vulnerabilities should get CVSS vectors. Journal/evidence tampering = integrity impact.
- **Severity review:** Normalize to Red Hat terms.

## Coverage Criteria

- Authorization controls assessed
- Secrets exposure checked
- At least one attack chain traced
- Analyst classification applied (vulnerability vs weakness)
- CVSS scores assigned to vulnerabilities
- Severities reviewed against Red Hat standard
