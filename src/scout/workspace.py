"""Workspace manager — filesystem-backed assessment state."""

from __future__ import annotations

import fcntl
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

WORKSPACE_DIRS = ["findings", "evidence", "report", "artifacts"]

REQUIRED_CONFIG_SECTIONS = ["Environment", "Scope", "Profile"]


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    source: str
    status: str = "pending"
    cwe: str = ""
    location: str = ""
    description: str = ""
    classification: str = ""
    cvss: str = ""
    related_findings: str = ""


@dataclass
class WorkspaceStatus:
    name: str
    path: str
    findings: dict[str, int] = field(default_factory=dict)
    total_findings: int = 0
    has_environment: bool = False
    has_scope: bool = False
    has_profile: bool = False


def create(path: str, name: str) -> Path:
    """Create a new workspace directory structure."""
    workspace = Path(path)
    workspace.mkdir(parents=True, exist_ok=True)

    for d in WORKSPACE_DIRS:
        (workspace / d).mkdir(exist_ok=True)

    journal = workspace / "journal.md"
    if not journal.exists():
        journal.write_text(f"# Testing Journal — {name}\n\n")

    return workspace


def load(path: str) -> Path:
    """Validate and return an existing workspace path."""
    workspace = Path(path)
    if not workspace.is_dir():
        raise FileNotFoundError(f"Workspace not found: {path}")

    missing = [d for d in WORKSPACE_DIRS if not (workspace / d).is_dir()]
    if missing:
        raise ValueError(f"Invalid workspace — missing directories: {', '.join(missing)}")

    return workspace


def _next_finding_id(workspace: Path) -> str:
    """Generate the next finding ID (f001, f002, ...) atomically."""
    findings_dir = workspace / "findings"
    for _ in range(100):
        existing = [f.stem for f in findings_dir.glob("f*.md")]
        if not existing:
            candidate = "f001"
        else:
            nums = [int(re.search(r"\d+", f).group()) for f in existing if re.search(r"\d+", f)]
            candidate = f"f{max(nums) + 1:03d}"
        try:
            fd = os.open(str(findings_dir / f"{candidate}.md"), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            return candidate
        except FileExistsError:
            continue
    raise RuntimeError("Could not allocate finding ID after 100 attempts")


def _parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    """Parse YAML-like frontmatter from a markdown file."""
    if not text.startswith("---"):
        return {}, text

    end = text.find("---", 3)
    if end == -1:
        return {}, text

    header = text[3:end].strip()
    body = text[end + 3:].strip()

    meta = {}
    for line in header.splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            meta[key.strip()] = value.strip()

    return meta, body


def _render_finding(finding: Finding) -> str:
    """Render a Finding as a markdown file with frontmatter."""
    lines = [
        "---",
        f"id: {finding.id}",
        f"title: {finding.title}",
        f"severity: {finding.severity}",
        f"source: {finding.source}",
        f"status: {finding.status}",
    ]
    if finding.cwe:
        lines.append(f"cwe: {finding.cwe}")
    if finding.location:
        lines.append(f"location: {finding.location}")
    if finding.classification:
        lines.append(f"classification: {finding.classification}")
    if finding.cvss:
        lines.append(f"cvss: {finding.cvss}")
    if finding.related_findings:
        lines.append(f"related_findings: {finding.related_findings}")
    lines.append("---")
    lines.append("")
    lines.append(finding.description)
    return "\n".join(lines) + "\n"


def add_finding(workspace: Path, title: str, severity: str, source: str,
                description: str = "", location: str = "", cwe: str = "") -> Finding:
    """Create a new finding and write it to the workspace."""
    finding_id = _next_finding_id(workspace)
    finding = Finding(
        id=finding_id, title=title, severity=severity, source=source,
        description=description, location=location, cwe=cwe,
    )
    (workspace / "findings" / f"{finding_id}.md").write_text(_render_finding(finding))
    return finding


def get_finding(workspace: Path, finding_id: str) -> Finding:
    """Read a finding by ID."""
    path = workspace / "findings" / f"{finding_id}.md"
    if not path.exists():
        raise FileNotFoundError(f"Finding not found: {finding_id}")

    meta, body = _parse_frontmatter(path.read_text())
    return Finding(
        id=meta.get("id", finding_id),
        title=meta.get("title", ""),
        severity=meta.get("severity", ""),
        source=meta.get("source", ""),
        status=meta.get("status", "pending"),
        cwe=meta.get("cwe", ""),
        location=meta.get("location", ""),
        description=body,
        classification=meta.get("classification", ""),
        cvss=meta.get("cvss", ""),
        related_findings=meta.get("related_findings", ""),
    )


def list_findings(workspace: Path, status: str = "", severity: str = "",
                  source: str = "", classification: str = "") -> list[Finding]:
    """List findings with optional filters."""
    findings = []
    for path in sorted((workspace / "findings").glob("f*.md")):
        finding = get_finding(workspace, path.stem)
        if status and finding.status != status:
            continue
        if severity and finding.severity != severity:
            continue
        if source and finding.source != source:
            continue
        if classification and finding.classification != classification:
            continue
        findings.append(finding)
    return findings


def update_finding(workspace: Path, finding_id: str, **updates: str) -> Finding:
    """Update fields on an existing finding."""
    finding = get_finding(workspace, finding_id)

    for key, value in updates.items():
        if hasattr(finding, key) and value:
            setattr(finding, key, value)

    (workspace / "findings" / f"{finding_id}.md").write_text(_render_finding(finding))
    return finding


def save_evidence(workspace: Path, finding_id: str, description: str,
                  content: str, evidence_type: str = "log") -> str:
    """Save evidence linked to a finding. Returns the evidence filename."""
    evidence_dir = workspace / "evidence"
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    filename = f"{finding_id}-{timestamp}-{evidence_type}.md"

    text = f"# Evidence: {description}\n\n"
    text += f"**Finding:** {finding_id}\n"
    text += f"**Type:** {evidence_type}\n"
    text += f"**Captured:** {timestamp}\n\n"
    text += "```\n"
    text += content
    text += "\n```\n"

    (evidence_dir / filename).write_text(text)
    return filename


def log_journal(workspace: Path, summary: str, action_type: str = "test",
                agent: str = "", details: str = "") -> None:
    """Append an entry to the testing journal."""
    journal = workspace / "journal.md"
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    entry = f"\n## [{timestamp}] {action_type}: {summary}\n\n"
    if agent:
        entry += f"**Agent:** {agent}\n\n"
    if details:
        entry += f"{details}\n"

    with open(journal, "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.write(entry)
        f.flush()


def read_journal(workspace: Path) -> str:
    """Read the full testing journal."""
    journal = workspace / "journal.md"
    if not journal.exists():
        return ""
    return journal.read_text()


def read_config(workspace: Path) -> str:
    """Read the workspace config file."""
    config_path = workspace / "config.md"
    if not config_path.exists():
        raise FileNotFoundError("No config.md found in workspace")
    return config_path.read_text()


def get_config_sections(workspace: Path) -> list[str]:
    """Return the top-level heading names present in config.md."""
    try:
        content = read_config(workspace)
    except FileNotFoundError:
        return []
    return [
        line.lstrip("#").strip()
        for line in content.splitlines()
        if line.startswith("## ")
    ]


def _get_section_content(config_text: str, section_name: str) -> str:
    """Extract the content of a ## section from config markdown."""
    target = section_name.upper()
    # For Profile, also accept Profiles (and vice versa)
    aliases = {target}
    if target == "PROFILE":
        aliases.add("PROFILES")
    elif target == "PROFILES":
        aliases.add("PROFILE")

    lines = config_text.splitlines()
    capturing = False
    content_lines = []
    for line in lines:
        if line.startswith("## "):
            heading = line.lstrip("#").strip().upper()
            if heading in aliases:
                capturing = True
                continue
            if capturing:
                break
        if capturing:
            content_lines.append(line)
    return "\n".join(content_lines).strip()


def validate_config(workspace: Path) -> list[str]:
    """Check that config.md contains all required sections with content. Returns list of problems."""
    try:
        content = read_config(workspace)
    except FileNotFoundError:
        return ["config.md not found"]

    sections = get_config_sections(workspace)
    section_names_upper = [s.upper() for s in sections]

    problems = []

    seen = {}
    for s in sections:
        key = s.upper()
        seen[key] = seen.get(key, 0) + 1
    for name, count in seen.items():
        if count > 1:
            problems.append(f"duplicate section: {name} (appears {count} times)")

    if "PROFILE" in seen and "PROFILES" in seen:
        problems.append("ambiguous: config has both Profile and Profiles sections — use one or the other")

    for required in REQUIRED_CONFIG_SECTIONS:
        # Accept Profile or Profiles as equivalent
        if required.upper() == "PROFILE":
            present = "PROFILE" in section_names_upper or "PROFILES" in section_names_upper
        else:
            present = required.upper() in section_names_upper
        if not present:
            problems.append(f"missing section: {required}")
        elif not _get_section_content(content, required):
            problems.append(f"empty section: {required}")

    return problems


def get_status(workspace: Path) -> WorkspaceStatus:
    """Compute workspace status summary."""
    name = workspace.name
    findings = list_findings(workspace)

    status_counts: dict[str, int] = {}
    for f in findings:
        status_counts[f.status] = status_counts.get(f.status, 0) + 1

    sections = get_config_sections(workspace)
    section_names_upper = [s.upper() for s in sections]

    return WorkspaceStatus(
        name=name,
        path=str(workspace),
        findings=status_counts,
        total_findings=len(findings),
        has_environment="ENVIRONMENT" in section_names_upper,
        has_scope="SCOPE" in section_names_upper,
        has_profile="PROFILES" in section_names_upper or "PROFILE" in section_names_upper,
    )
