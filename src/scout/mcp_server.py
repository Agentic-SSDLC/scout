"""Scout MCP server — tools for the Scout Claude Code plugin."""

from __future__ import annotations

from pathlib import Path

from mcp.server.fastmcp import FastMCP

from scout import workspace

mcp = FastMCP(
    "scout",
    instructions=(
        "Scout is an AI-driven DAST pipeline. These tools manage assessment "
        "workspaces where configs, findings, evidence, and the testing journal "
        "live on disk.\n\n"
        "Agents use external tools following this protocol:\n"
        "1. Examine output — separate findings from noise using the profile.\n"
        "2. Check list_findings to avoid duplicates; update existing findings.\n"
        "3. Call add_finding with impact in context, not just raw tool output.\n"
        "4. Call update_finding with tool output as evidence on confirmation.\n"
        "5. Use log_journal for decisions, observations, and skips.\n"
        "6. Call check_scope before modifying the target environment.\n\n"
        "Check the Journal setting in the config's Scope section:\n"
        "- 'reasoning': log thinking before each decision.\n"
        "- 'actions' (or not specified): only log notable decisions."
    ),
)

_active_workspace: Path | None = None


def _ws() -> Path:
    if _active_workspace is None:
        raise RuntimeError("No active workspace. Call init_workspace or load_workspace first.")
    return _active_workspace


# --- Workspace management ---


@mcp.tool()
async def init_workspace(path: str, name: str) -> str:
    """Create a new assessment workspace directory structure.

    Args:
        path: Directory path for the workspace
        name: Assessment name
    """
    global _active_workspace
    ws = workspace.create(path, name)
    _active_workspace = ws
    return f"Workspace created at {ws}\nDirectories: findings/, evidence/, report/\nJournal initialized."


@mcp.tool()
async def load_workspace(path: str) -> str:
    """Load an existing assessment workspace.

    Args:
        path: Path to the workspace directory
    """
    global _active_workspace
    ws = workspace.load(path)
    _active_workspace = ws
    status = workspace.get_status(ws)

    lines = [f"Workspace loaded: {status.name}"]
    lines.append(f"Findings: {status.total_findings}")
    if status.findings:
        lines.append("  " + ", ".join(f"{k}: {v}" for k, v in status.findings.items()))
    lines.append(f"Environment config: {'yes' if status.has_environment else 'missing'}")
    lines.append(f"Scope config: {'yes' if status.has_scope else 'missing'}")
    lines.append(f"Profile: {'yes' if status.has_profile else 'missing'}")
    return "\n".join(lines)


@mcp.tool()
async def get_status() -> str:
    """Get a summary of the active assessment workspace."""
    status = workspace.get_status(_ws())

    lines = [f"Assessment: {status.name}", f"Path: {status.path}"]
    lines.append(f"Total findings: {status.total_findings}")
    if status.findings:
        for s, count in status.findings.items():
            lines.append(f"  {s}: {count}")
    lines.append(f"Environment: {'configured' if status.has_environment else 'not configured'}")
    lines.append(f"Scope: {'configured' if status.has_scope else 'not configured'}")
    lines.append(f"Profile: {'loaded' if status.has_profile else 'not loaded'}")
    has_plan = (_ws() / "test-plan.md").exists()
    lines.append(f"Test plan: {'yes' if has_plan else 'not yet'}")
    return "\n".join(lines)


# --- Assessment ---


@mcp.tool()
async def start_assessment(workspace_path: str) -> str:
    """Start an assessment: validate config, load profiles, and return context.

    This is the single entry point. It loads the workspace, validates
    config, loads profiles, and returns the assessment context for the
    coordinator to proceed with its workflow.

    Args:
        workspace_path: Path to the workspace directory (must have config.md)
    """
    await load_workspace(workspace_path)
    ws = _ws()

    problems = workspace.validate_config(ws)
    if problems:
        return "BLOCKED: config.md has problems:\n" + "\n".join(f"  - {p}" for p in problems)

    config = workspace.read_config(ws)
    profile_result = await load_profiles()
    if profile_result.startswith("Error") or profile_result.startswith("No profiles"):
        return f"BLOCKED: {profile_result}"

    workspace.log_journal(ws, "Assessment started", action_type="decision")

    return (
        f"Assessment ready: {ws.name}\n\n"
        f"--- Config ---\n{config}\n\n"
        f"--- Profiles ---\n{profile_result}\n\n"
        "Follow your coordinator instructions to proceed."
    )


# --- Profiles ---


@mcp.tool()
async def list_available_profiles() -> str:
    """List the built-in testing profiles shipped with Scout."""
    from scout.profiles import list_profiles

    profiles = list_profiles()
    if not profiles:
        return "No profiles available."
    lines = [f"- **{pid}**: {desc}" for pid, desc in profiles]
    return "Available profiles:\n" + "\n".join(lines)


@mcp.tool()
async def load_profiles() -> str:
    """Load profiles listed in the config's ## Profiles section.

    Reads the profile IDs from config.md and loads each one from Scout's
    built-in profiles. Returns all profile content so you can reason about
    the testing methodology.
    """
    from scout.profiles import load_profile as _load

    ws = _ws()
    try:
        config = workspace.read_config(ws)
    except FileNotFoundError:
        return "Error: no config.md found. Create a config with a ## Profiles section first."

    profile_ids = _parse_profile_list(config)
    if not profile_ids:
        return "No profiles listed in config.md. Add a ## Profiles (or ## Profile) section with profile IDs."

    loaded = []
    errors = []
    for pid in profile_ids:
        try:
            content = _load(pid)
            loaded.append((pid, content))
        except ValueError as e:
            errors.append(str(e))

    if errors:
        return "Errors loading profiles:\n" + "\n".join(f"  - {e}" for e in errors)

    for pid, _ in loaded:
        workspace.log_journal(ws, f"Profile '{pid}' loaded", action_type="decision")

    combined = "\n\n---\n\n".join(content for _, content in loaded)
    names = ", ".join(pid for pid, _ in loaded)
    return f"Loaded {len(loaded)} profile(s): {names}\n\n{combined}"


def _parse_profile_list(config_text: str) -> list[str]:
    """Extract profile IDs from the ## Profiles or ## Profile section of config.md."""
    lines = config_text.splitlines()
    in_profiles = False
    profile_ids = []
    for line in lines:
        heading = line.strip().upper()
        if heading == "## PROFILES" or heading == "## PROFILE":
            in_profiles = True
            continue
        if in_profiles and line.startswith("## "):
            break
        if in_profiles:
            text = line.strip()
            if text.startswith("- "):
                text = text[2:].strip()
            if text and not text.startswith("<!--") and not text.startswith("_"):
                profile_ids.append(text)
    return profile_ids


# --- Ingestion ---


@mcp.tool()
async def ingest_sarif(sarif_path: str) -> str:
    """Ingest findings from a SARIF 2.1.0 file into the workspace.

    Parses the SARIF file and creates a finding for each result. Covers
    any SARIF-compliant tool (Semgrep, CodeQL, Checkov, etc.).

    Args:
        sarif_path: Path to the SARIF JSON file
    """
    import json
    from pathlib import Path

    from scout.ingestion.sarif import parse_sarif

    path = Path(sarif_path)
    if not path.exists():
        return f"Error: file not found: {sarif_path}"
    try:
        json.loads(path.read_text())
    except json.JSONDecodeError:
        return f"Error: not valid JSON: {sarif_path}"

    ws = _ws()
    parsed = parse_sarif(sarif_path)

    existing = workspace.list_findings(ws)
    existing_keys = {(f.title, f.location) for f in existing}

    added = 0
    skipped = 0
    for f in parsed:
        key = (f["title"], f["location"])
        if key in existing_keys:
            skipped += 1
            continue
        workspace.add_finding(ws, **f)
        existing_keys.add(key)
        added += 1

    sources = {f["source"] for f in parsed}
    source_str = ", ".join(sorted(sources)) if sources else "unknown"

    result = f"Ingested {added} finding(s) from {source_str}"
    if skipped:
        result += f" ({skipped} duplicate(s) skipped)"

    workspace.log_journal(ws, result, action_type="ingestion")
    return result


@mcp.tool()
async def ingest_sarif_directory(directory: str) -> str:
    """Auto-discover and ingest all SARIF files in a directory.

    Recursively finds all .sarif and .sarif.json files and ingests each one.

    Args:
        directory: Path to directory containing SARIF files
    """
    from pathlib import Path

    dir_path = Path(directory)
    if not dir_path.is_dir():
        return f"Error: directory not found: {directory}"

    sarif_files = sorted(dir_path.rglob("*.sarif")) + sorted(dir_path.rglob("*.sarif.json"))
    if not sarif_files:
        return f"No SARIF files found in {directory}"

    results = []
    for sf in sarif_files:
        result = await ingest_sarif(str(sf))
        results.append(f"  {sf.name}: {result}")

    summary = f"Processed {len(sarif_files)} SARIF file(s) from {directory}:\n"
    summary += "\n".join(results)
    return summary


# --- Configuration ---


@mcp.tool()
async def read_config() -> str:
    """Read the workspace config (environment, scope, and profile)."""
    return workspace.read_config(_ws())


@mcp.tool()
async def validate_config() -> str:
    """Check that the workspace config has all required sections.

    Required sections: Environment, Scope, Profile (or Profiles).
    """
    problems = workspace.validate_config(_ws())
    if problems:
        return "BLOCKED: config.md has problems:\n" + "\n".join(f"  - {p}" for p in problems)

    sections = workspace.get_config_sections(_ws())
    lines = ["Config valid. Sections found:"]
    for s in sections:
        lines.append(f"  - {s}")
    return "\n".join(lines)


@mcp.tool()
async def check_scope(target: str, action: str) -> str:
    """Check whether a planned action is within the assessment scope.

    Reads the Scope section from config.md and returns it for evaluation.

    Args:
        target: The target (host, service, endpoint) to act on
        action: The planned action (e.g., 'run PoC', 'scan port', 'send request')
    """
    try:
        config_content = workspace.read_config(_ws())
    except FileNotFoundError:
        return "BLOCKED: No config.md found. Cannot verify scope."

    from scout.workspace import _get_section_content

    scope_content = _get_section_content(config_content, "Scope")
    if not scope_content:
        return "BLOCKED: config.md has no Scope section. Cannot verify scope."

    return (
        f"Target: {target}\n"
        f"Action: {action}\n\n"
        f"--- Scope ---\n{scope_content}\n---\n\n"
        "Review the scope rules above and determine if this target and action are permitted."
    )


# --- Findings ---


@mcp.tool()
async def add_finding(title: str, severity: str, source: str,
                      description: str = "", location: str = "", cwe: str = "") -> str:
    """Record a new security finding.

    Args:
        title: Short title for the finding
        severity: One of critical, high, medium, low, info
        source: Where this finding came from (e.g., semgrep, manual, code_review)
        description: Detailed description of the finding
        location: Where in the code or system (file path, URL, etc.)
        cwe: CWE identifier if applicable (e.g., CWE-89)
    """
    finding = workspace.add_finding(_ws(), title, severity, source, description, location, cwe)
    workspace.log_journal(_ws(), f"Finding {finding.id} added: {title} [{severity}]", action_type="finding")
    return f"Finding recorded: {finding.id} — {finding.title} [{finding.severity}]"


@mcp.tool()
async def list_findings(status: str = "", severity: str = "", source: str = "",
                        classification: str = "") -> str:
    """List findings in the workspace, optionally filtered.

    Args:
        status: Filter by status (pending, confirmed, validated, potential, false_positive)
        severity: Filter by severity (critical, important, moderate, low)
        source: Filter by source tool
        classification: Filter by classification (vulnerability, weakness)
    """
    findings = workspace.list_findings(_ws(), status, severity, source, classification)
    if not findings:
        return "No findings match the given filters."

    lines = [f"Found {len(findings)} finding(s):"]
    for f in findings:
        line = f"  {f.id}: [{f.severity}] {f.title} — {f.status}"
        if f.source:
            line += f" (from {f.source})"
        lines.append(line)
    return "\n".join(lines)


@mcp.tool()
async def get_finding(finding_id: str) -> str:
    """Read the full details of a finding.

    Args:
        finding_id: The finding ID (e.g., f001)
    """
    f = workspace.get_finding(_ws(), finding_id)
    lines = [
        f"# {f.id}: {f.title}",
        f"**Severity:** {f.severity}",
        f"**Source:** {f.source}",
        f"**Status:** {f.status}",
    ]
    if f.cwe:
        lines.append(f"**CWE:** {f.cwe}")
    if f.location:
        lines.append(f"**Location:** {f.location}")
    if f.classification:
        lines.append(f"**Classification:** {f.classification}")
    if f.cvss:
        lines.append(f"**CVSS:** {f.cvss}")
    if f.related_findings:
        lines.append(f"**Related findings:** {f.related_findings}")
    lines.append("")
    lines.append(f.description)
    return "\n".join(lines)


@mcp.tool()
async def update_finding(finding_id: str, status: str = "", description: str = "",
                         severity: str = "", classification: str = "", cvss: str = "",
                         related_findings: str = "", evidence: str = "",
                         evidence_description: str = "", evidence_type: str = "log") -> str:
    """Update a finding's status or details, optionally attaching evidence.

    Args:
        finding_id: The finding ID (e.g., f001)
        status: New status (pending, confirmed, validated, potential, false_positive)
        description: Updated description
        severity: Updated severity (critical, important, moderate, low per Red Hat classification)
        classification: Classification (vulnerability, weakness)
        cvss: CVSS 3.1 vector string with score
        related_findings: Comma-separated IDs of related findings (for report consolidation)
        evidence: Evidence content to attach (log output, response body, PoC output, etc.)
        evidence_description: What the evidence shows
        evidence_type: Type of evidence (log, response, poc_output, screenshot)
    """
    updates = {}
    if status:
        updates["status"] = status
    if description:
        updates["description"] = description
    if severity:
        updates["severity"] = severity
    if classification:
        updates["classification"] = classification
    if cvss:
        updates["cvss"] = cvss
    if related_findings:
        updates["related_findings"] = related_findings

    f = workspace.update_finding(_ws(), finding_id, **updates)

    evidence_file = ""
    if evidence:
        evidence_file = workspace.save_evidence(
            _ws(), finding_id, evidence_description or "Evidence", evidence, evidence_type,
        )

    journal_parts = [f"Finding {f.id} updated"]
    if status:
        journal_parts.append(f"status={status}")
    if evidence_file:
        journal_parts.append(f"evidence={evidence_file}")
    workspace.log_journal(_ws(), ", ".join(journal_parts), action_type="finding")

    result = f"Updated {f.id}: status={f.status}, severity={f.severity}"
    if evidence_file:
        result += f"\nEvidence saved: {evidence_file}"
    return result


# --- File operations ---


@mcp.tool()
async def write_file(path: str, content: str) -> str:
    """Write content to a file in the workspace.

    Use this for writing reports, artifacts, or any file that needs to be
    created in the workspace. The path is relative to the workspace root.
    Absolute paths and path traversal (../) are rejected.

    Args:
        path: File path relative to workspace root (e.g., report/report.md)
        content: Content to write
    """
    if path.startswith("/") or ".." in path:
        return f"Error: path must be relative to workspace and cannot contain '..': {path}"
    ws = _ws()
    target = (ws / path).resolve()
    if not str(target).startswith(str(ws.resolve())):
        return f"Error: path escapes workspace: {path}"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)
    return f"Written: {path} ({len(content)} bytes)"


# --- Journal ---


@mcp.tool()
async def log_journal(summary: str, action_type: str = "decision",
                      agent: str = "", details: str = "") -> str:
    """Log a decision, observation, or reasoning to the testing journal.

    Mechanical actions (findings added, evidence saved, status changes) are
    auto-logged by the tools that perform them. Use this tool for decisions,
    reasoning, skipped tests, and observations that explain the "why."

    Args:
        summary: One-line summary of the decision or observation
        action_type: Type of entry (decision, skip, observation, error)
        agent: Which agent or tool produced this entry
        details: Additional details and reasoning (markdown)
    """
    workspace.log_journal(_ws(), summary, action_type, agent, details)
    return f"Journal entry logged: [{action_type}] {summary}"


@mcp.tool()
async def read_journal() -> str:
    """Read the full testing journal."""
    content = workspace.read_journal(_ws())
    if not content.strip():
        return "Journal is empty."
    return content


@mcp.tool()
async def oc_login(server: str, credential_id: str, token: str = "", username: str = "", password: str = "") -> str:
    """Authenticate against an OpenShift cluster and create a kubeconfig for this credential.

    Each credential_id gets its own isolated kubeconfig file. Use the same credential_id
    in subsequent oc_whoami and oc_derive_role calls.

    Args:
        server: OpenShift API server URL (e.g. https://api.cluster.example.com:6443)
        credential_id: A label to identify this credential (any string, e.g. "admin", "readonly")
        token: Bearer token for authentication
        username: Username for basic auth (use with password)
        password: Password for basic auth (use with username)
    """
    from scout.tools.oc import login

    result = await login(
        server=server,
        credential_id=credential_id,
        token=token or None,
        username=username or None,
        password=password or None,
    )
    if result["exit_code"] == 0:
        return f"Login successful for credential '{credential_id}'.\n{result['stdout']}"
    return f"Login failed for credential '{credential_id}'.\n{result['stderr']}"


@mcp.tool()
async def oc_whoami(credential_id: str) -> str:
    """Return the identity (user, service account, etc.) for a previously logged-in credential.

    Args:
        credential_id: The credential label used in oc_login
    """
    from scout.tools.oc import whoami

    result = await whoami(credential_id)
    if result["exit_code"] == 0:
        return f"Identity for '{credential_id}': {result['stdout']}"
    return f"Failed to get identity for '{credential_id}'.\n{result['stderr']}"


@mcp.tool()
async def oc_derive_role(credential_id: str) -> str:
    """Derive the privilege role for a previously logged-in credential.

    Runs targeted permission checks and classifies the credential as one of:
    cluster-admin, admin, editor, viewer, or minimal.

    Args:
        credential_id: The credential label used in oc_login
    """
    from scout.tools.oc import derive_role

    result = await derive_role(credential_id)
    return f"Role for '{credential_id}': {result['role']}"


# --- Kubernetes Signal Observation ---


@mcp.tool()
async def k8s_mark(namespaces: str, label_selector: str = "") -> str:
    """Begin observing Kubernetes signals across one or more namespaces.

    Snapshots the current state of pod health (restart counts, container statuses)
    and cluster events in the specified namespaces. After performing an action,
    call k8s_collect to see what changed.

    Requires an administrator credential to have been set up via oc_login and
    oc_derive_role — the tool reads pod logs, events, and pod metadata across
    namespaces, which requires broad read access. The admin kubeconfig is
    auto-detected from existing credentials.

    Only one mark exists at a time — calling this replaces any previous mark.

    Args:
        namespaces: Comma-separated list of namespaces to watch (e.g., "operator-ns,tenant-1,tenant-2")
        label_selector: Optional label selector to filter which pods to watch for logs and health
                        (e.g., "app=my-operator"). Events are always collected namespace-wide.
    """
    from scout.tools.k8s_signals import mark

    ns_list = [ns.strip() for ns in namespaces.split(",") if ns.strip()]
    if not ns_list:
        return "Error: at least one namespace is required."

    try:
        return await mark(ns_list, label_selector)
    except RuntimeError as e:
        return f"Error: {e}"


@mcp.tool()
async def k8s_collect() -> str:
    """Collect all Kubernetes signals that changed since the mark was set.

    Returns new pod log lines, new or recurring events, and pod health changes
    (restart count deltas, status transitions, pods appearing/disappearing),
    grouped by namespace. Clears the mark after collection.

    Call k8s_mark before this tool.
    """
    from scout.tools.k8s_signals import collect

    try:
        return await collect()
    except RuntimeError as e:
        return f"Error: {e}"


@mcp.tool()
async def k8s_clear_mark() -> str:
    """Discard the current Kubernetes signal mark without collecting.

    Use when you need to reset the observation window — e.g., after an action
    that produced irrelevant noise, or when changing the set of watched namespaces.
    """
    from scout.tools.k8s_signals import clear_mark

    return clear_mark()


def main():
    mcp.run()


if __name__ == "__main__":
    main()
