"""SARIF 2.1.0 parser — universal baseline for SAST result ingestion."""

from __future__ import annotations

import json
from pathlib import Path

LEVEL_TO_SEVERITY = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "info",
}


def parse_sarif(path: str) -> list[dict]:
    """Parse a SARIF 2.1.0 file and return normalized finding dicts.

    Each dict has keys matching workspace.add_finding:
    title, severity, source, description, location, cwe.
    """
    data = json.loads(Path(path).read_text())
    findings = []

    for run in data.get("runs", []):
        tool_name = run.get("tool", {}).get("driver", {}).get("name", "unknown")
        rules_by_id = _build_rule_index(run)

        run_findings: list[tuple[dict, str]] = []
        for result in run.get("results", []):
            rule_id = result.get("ruleId", "")
            rule = rules_by_id.get(rule_id, {})

            title = _extract_title(result, rule)
            severity = _extract_severity(result, rule)
            description = _extract_description(result, rule)
            location = _extract_location(result)
            cwe = _extract_cwe(rule)

            run_findings.append((
                {
                    "title": title,
                    "severity": severity,
                    "source": tool_name,
                    "description": description,
                    "location": location,
                    "cwe": cwe,
                },
                rule_id,
            ))

        findings.extend(_deduplicate_variants(run_findings))

    return findings


def _is_variant(rule_a: str, rule_b: str) -> bool:
    """True when one rule ID is a prefix of the other at a ``-`` or ``/`` boundary."""
    if rule_a == rule_b:
        return True
    short, long = sorted([rule_a, rule_b], key=len)
    return long.startswith(short) and long[len(short)] in ("-", "/")


def _deduplicate_variants(findings_with_rules: list[tuple[dict, str]]) -> list[dict]:
    """Deduplicate findings where rule variants flag the same location.

    Some SAST tools (e.g., Beagle) emit a detailed and a simplified variant of
    the same rule.  When two findings share a location and one rule ID is a
    prefix of the other at a ``-`` or ``/`` boundary, they are treated as
    variants and only the finding with the longer description is kept.
    """
    by_location: dict[str, list[tuple[dict, str]]] = {}
    no_location: list[dict] = []

    for finding, rule_id in findings_with_rules:
        loc = finding.get("location", "")
        if loc:
            by_location.setdefault(loc, []).append((finding, rule_id))
        else:
            no_location.append(finding)

    result = list(no_location)
    for group in by_location.values():
        if len(group) == 1:
            result.append(group[0][0])
            continue

        kept: list[tuple[dict, str]] = []
        for finding, rule_id in sorted(group, key=lambda x: len(x[1])):
            merged = False
            if rule_id:
                for i, (kept_f, kept_rid) in enumerate(kept):
                    if kept_rid and _is_variant(rule_id, kept_rid):
                        if len(finding.get("description", "")) > len(kept_f.get("description", "")):
                            kept[i] = (finding, rule_id)
                        merged = True
                        break
            if not merged:
                kept.append((finding, rule_id))

        result.extend(f for f, _ in kept)

    return result


def _build_rule_index(run: dict) -> dict[str, dict]:
    rules = run.get("tool", {}).get("driver", {}).get("rules", [])
    return {r.get("id", ""): r for r in rules}


def _extract_title(result: dict, rule: dict) -> str:
    msg = result.get("message", {}).get("text", "")
    if msg:
        return msg.split("\n")[0][:200]
    short = rule.get("shortDescription", {})
    if isinstance(short, dict):
        return short.get("text", rule.get("id", "Unknown finding"))
    return str(short) if short else rule.get("id", "Unknown finding")


def _extract_severity(result: dict, rule: dict) -> str:
    result_props = result.get("properties", {})
    rule_props = rule.get("properties", {})
    security_severity = result_props.get("security-severity") or rule_props.get("security-severity")
    if security_severity is not None:
        try:
            score = float(security_severity)
            if score >= 9.0:
                return "critical"
            if score >= 7.0:
                return "high"
            if score >= 4.0:
                return "medium"
            return "low"
        except (ValueError, TypeError):
            pass

    level = result.get("level", "warning")
    return LEVEL_TO_SEVERITY.get(level, "medium")


def _extract_description(result: dict, rule: dict) -> str:
    parts = []
    msg = result.get("message", {}).get("text", "")
    if msg:
        parts.append(msg)

    full_desc = rule.get("fullDescription", {})
    if isinstance(full_desc, dict):
        text = full_desc.get("text", "")
        if text and text != msg:
            parts.append(text)

    help_text = rule.get("help", {})
    if isinstance(help_text, dict):
        text = help_text.get("text", "")
        if text:
            parts.append(text)

    return "\n\n".join(parts)


def _extract_location(result: dict) -> str:
    locations = result.get("locations", [])
    if not locations:
        return ""

    phys = locations[0].get("physicalLocation", {})
    artifact = phys.get("artifactLocation", {})
    uri = artifact.get("uri", "")
    region = phys.get("region", {})
    line = region.get("startLine")

    if uri and line:
        return f"{uri}:{line}"
    return uri


def _extract_cwe(rule: dict) -> str:
    props = rule.get("properties", {})

    cwe_list = props.get("cwe", [])
    if isinstance(cwe_list, list) and cwe_list:
        return cwe_list[0].upper() if isinstance(cwe_list[0], str) else ""
    if isinstance(cwe_list, str):
        return cwe_list.upper()

    tags = props.get("tags", [])
    for tag in tags:
        if isinstance(tag, str) and tag.upper().startswith("CWE-"):
            return tag.upper()
        if isinstance(tag, str) and tag.startswith("external/cwe/"):
            return tag.replace("external/cwe/", "").upper()

    return ""
