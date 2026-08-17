"""End-to-end tests for Scout MCP tools."""

import pytest

from scout import mcp_server
from scout.mcp_server import (
    add_finding,
    check_scope,
    get_finding,
    get_status,
    init_workspace,
    list_findings,
    load_profiles,
    load_workspace,
    log_journal,
    read_config,
    read_journal,
    start_assessment,
    update_finding,
    validate_config,
)


@pytest.fixture(autouse=True)
def _reset_workspace():
    """Reset the active workspace between tests."""
    mcp_server._active_workspace = None
    yield
    mcp_server._active_workspace = None


@pytest.fixture
async def ws(tmp_path):
    result = await init_workspace(str(tmp_path / "test"), "Smoke Test")
    assert "Workspace created" in result
    return tmp_path / "test"


class TestWorkspaceTools:
    async def test_init_and_status(self, ws):
        result = await get_status()
        assert "Total findings: 0" in result
        assert "not configured" in result

    async def test_load_workspace(self, ws):
        mcp_server._active_workspace = None
        result = await load_workspace(str(ws))
        assert "Workspace loaded" in result

    async def test_no_workspace_raises(self):
        with pytest.raises(RuntimeError, match="No active workspace"):
            await get_status()


class TestConfigTools:
    async def test_read_config(self, ws):
        (ws / "config.md").write_text("# Config\n\n## Environment\nTarget: localhost\n\n## Scope\nRules")
        result = await read_config()
        assert "Environment" in result
        assert "localhost" in result

    async def test_check_scope_with_scope(self, ws):
        config = "# Config\n\n## Environment\nTarget\n\n## Scope\n\n### Allowed\n- localhost\n\n## Profile\n- test\n"
        (ws / "config.md").write_text(config)
        result = await check_scope("localhost", "run PoC")
        assert "localhost" in result
        assert "Scope" in result

    async def test_check_scope_without_config(self, ws):
        result = await check_scope("localhost", "scan")
        assert "BLOCKED" in result

    async def test_check_scope_without_scope_section(self, ws):
        (ws / "config.md").write_text("# Config\n\n## Environment\nTarget\n")
        result = await check_scope("localhost", "scan")
        assert "BLOCKED" in result

    async def test_validate_config_complete(self, ws):
        (ws / "config.md").write_text(
            "# Config\n\n## Environment\nTarget\n\n## Scope\nRules\n\n## Profiles\n- test\n"
        )
        result = await validate_config()
        assert "valid" in result.lower()

    async def test_validate_config_missing(self, ws):
        result = await validate_config()
        assert "BLOCKED" in result

    async def test_validate_config_missing_profile(self, ws):
        (ws / "config.md").write_text("# Config\n\n## Environment\nTarget\n\n## Scope\nRules\n")
        result = await validate_config()
        assert "BLOCKED" in result
        assert "Profile" in result

    async def test_load_profiles_from_config(self, ws):
        (ws / "config.md").write_text(
            "# Config\n\n## Environment\nTarget\n\n## Scope\nRules\n\n"
            "## Profiles\n- openshift-operator\n"
        )
        result = await load_profiles()
        assert "1 profile(s)" in result
        assert "openshift-operator" in result

    async def test_load_profiles_missing_section(self, ws):
        (ws / "config.md").write_text("# Config\n\n## Environment\nTarget\n")
        result = await load_profiles()
        assert "No profiles listed" in result

    async def test_load_profiles_invalid_id(self, ws):
        (ws / "config.md").write_text("# Config\n\n## Profiles\n- nonexistent\n")
        result = await load_profiles()
        assert "Error" in result

    async def test_load_profiles_singular_heading(self, ws):
        (ws / "config.md").write_text(
            "# Config\n\n## Environment\nTarget\n\n## Scope\nRules\n\n"
            "## Profile\n- openshift-operator\n"
        )
        result = await load_profiles()
        assert "1 profile(s)" in result


class TestFindingTools:
    async def test_add_and_get(self, ws):
        result = await add_finding(
            "SQL Injection", "high", "semgrep", description="Found in login.py", cwe="CWE-89"
        )
        assert "f001" in result
        assert "SQL Injection" in result

        detail = await get_finding("f001")
        assert "SQL Injection" in detail
        assert "CWE-89" in detail

    async def test_add_finding_auto_journals(self, ws):
        await add_finding("XSS", "medium", "semgrep")
        journal = await read_journal()
        assert "f001" in journal
        assert "XSS" in journal

    async def test_list_findings(self, ws):
        await add_finding("First", "high", "semgrep")
        await add_finding("Second", "low", "bandit")

        result = await list_findings()
        assert "2 finding(s)" in result
        assert "First" in result
        assert "Second" in result

    async def test_list_findings_filtered(self, ws):
        await add_finding("High one", "high", "semgrep")
        await add_finding("Low one", "low", "bandit")

        result = await list_findings(severity="high")
        assert "1 finding(s)" in result
        assert "High one" in result
        assert "Low one" not in result

    async def test_update_finding(self, ws):
        await add_finding("Test", "medium", "manual")
        result = await update_finding("f001", status="confirmed")
        assert "confirmed" in result

        detail = await get_finding("f001")
        assert "confirmed" in detail

    async def test_update_finding_with_evidence(self, ws):
        await add_finding("Test", "high", "manual")
        result = await update_finding(
            "f001", status="confirmed",
            evidence="HTTP 200 OK\n{\"admin\": true}",
            evidence_description="PoC proved admin access",
            evidence_type="poc_output",
        )
        assert "confirmed" in result
        assert "Evidence saved" in result
        assert (ws / "evidence").iterdir().__next__()

    async def test_update_finding_auto_journals(self, ws):
        await add_finding("Test", "high", "manual")
        await update_finding("f001", status="confirmed")
        journal = await read_journal()
        assert "f001 updated" in journal
        assert "confirmed" in journal

    async def test_update_finding_classification(self, ws):
        await add_finding("Test", "high", "manual")
        result = await update_finding("f001", classification="vulnerability")
        assert "f001" in result

        detail = await get_finding("f001")
        assert "vulnerability" in detail

    async def test_update_finding_cvss(self, ws):
        await add_finding("Test", "critical", "manual")
        cvss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H (10.0)"
        await update_finding("f001", cvss=cvss)

        detail = await get_finding("f001")
        assert "CVSS:3.1" in detail
        assert "10.0" in detail

    async def test_list_findings_by_classification(self, ws):
        await add_finding("Vuln", "high", "tester")
        await add_finding("Weak", "low", "tester")
        await update_finding("f001", classification="vulnerability")
        await update_finding("f002", classification="weakness")

        result = await list_findings(classification="vulnerability")
        assert "1 finding(s)" in result
        assert "Vuln" in result

    async def test_update_finding_related_findings(self, ws):
        await add_finding("Primary", "high", "planner")
        await add_finding("Related", "high", "CodeQL")
        await update_finding("f001", related_findings="f002")

        detail = await get_finding("f001")
        assert "f002" in detail
        assert "Related findings" in detail


class TestWriteFile:
    async def test_write_file(self, ws):
        from scout.mcp_server import write_file

        result = await write_file("report/report.md", "# Test Report\n\nContent here.")
        assert "Written" in result
        assert (ws / "report" / "report.md").exists()
        assert "Content here" in (ws / "report" / "report.md").read_text()

    async def test_write_file_creates_directories(self, ws):
        from scout.mcp_server import write_file

        await write_file("new/nested/dir/file.txt", "hello")
        assert (ws / "new" / "nested" / "dir" / "file.txt").exists()

    async def test_write_file_reports_size(self, ws):
        from scout.mcp_server import write_file

        content = "x" * 1000
        result = await write_file("test.txt", content)
        assert "1000 bytes" in result

    async def test_write_file_rejects_absolute_path(self, ws):
        from scout.mcp_server import write_file

        result = await write_file("/etc/passwd", "bad")
        assert "Error" in result

    async def test_write_file_rejects_path_traversal(self, ws):
        from scout.mcp_server import write_file

        result = await write_file("../../etc/passwd", "bad")
        assert "Error" in result


class TestJournalTools:
    async def test_log_decision_and_read(self, ws):
        await log_journal("Chose to test injection first", action_type="decision",
                          details="Profile prioritizes injection points")
        await log_journal("Skipped port scan — out of scope", action_type="skip")

        result = await read_journal()
        assert "injection first" in result
        assert "out of scope" in result


class TestStartAssessment:
    async def test_start_assessment(self, tmp_path):
        mcp_server._active_workspace = None
        ws = tmp_path / "assessment"
        ws.mkdir()
        for d in ["findings", "evidence", "report", "artifacts"]:
            (ws / d).mkdir()
        (ws / "journal.md").write_text("# Journal\n\n")
        (ws / "config.md").write_text(
            "# Config\n\n## Environment\nTarget at localhost\n\n"
            "## Scope\nAutonomous\n\n## Profiles\n- openshift-operator\n"
        )
        result = await start_assessment(str(ws))
        assert "Assessment ready" in result
        assert "Config" in result
        assert "Profiles" in result
        assert "OpenShift Operator" in result

    async def test_start_assessment_missing_config(self, tmp_path):
        mcp_server._active_workspace = None
        ws = tmp_path / "bad"
        ws.mkdir()
        for d in ["findings", "evidence", "report", "artifacts"]:
            (ws / d).mkdir()
        (ws / "journal.md").write_text("# Journal\n\n")
        result = await start_assessment(str(ws))
        assert "BLOCKED" in result

    async def test_start_assessment_bad_profile(self, tmp_path):
        mcp_server._active_workspace = None
        ws = tmp_path / "bad-profile"
        ws.mkdir()
        for d in ["findings", "evidence", "report", "artifacts"]:
            (ws / d).mkdir()
        (ws / "journal.md").write_text("# Journal\n\n")
        (ws / "config.md").write_text(
            "# Config\n\n## Environment\nTarget\n\n"
            "## Scope\nAutonomous\n\n## Profiles\n- nonexistent\n"
        )
        result = await start_assessment(str(ws))
        assert "BLOCKED" in result


class TestEndToEnd:
    async def test_full_workflow(self, ws):
        """Simulate a minimal assessment workflow through MCP tools."""
        (ws / "config.md").write_text(
            "# Config\n\n"
            "## Environment\nApp at localhost:8080\n\n"
            "## Scope\n### Allowed\n- localhost:8080\n\n"
            "## Profiles\n- openshift-operator\n"
        )

        validation = await validate_config()
        assert "valid" in validation.lower()

        config = await read_config()
        assert "localhost:8080" in config

        scope_result = await check_scope("localhost:8080", "run SQL injection PoC")
        assert "Scope" in scope_result

        await add_finding("SQL Injection in /login", "high", "semgrep",
                          description="Unsanitized user input in query",
                          location="app/auth.py:42", cwe="CWE-89")

        await log_journal("Testing SQL injection on /login", action_type="decision",
                          agent="experimenter", details="Payload: ' OR 1=1 --")

        await update_finding("f001", status="confirmed",
                             evidence="HTTP 200 with admin data",
                             evidence_description="SQL injection confirmed",
                             evidence_type="poc_output")

        status = await get_status()
        assert "confirmed: 1" in status

        finding = await get_finding("f001")
        assert "confirmed" in finding

        journal = await read_journal()
        assert "SQL Injection" in journal
        assert "f001 updated" in journal
        assert "Testing SQL injection" in journal

    async def test_autonomous_startup(self, tmp_path):
        """Simulate the autonomous assessment startup sequence."""
        from pathlib import Path

        from scout.mcp_server import ingest_sarif_directory, start_assessment

        mcp_server._active_workspace = None
        fixtures = Path(__file__).parent / "fixtures"

        # Set up workspace with config pointing at fixtures for SARIF
        ws = tmp_path / "auto-assessment"
        ws.mkdir()
        for d in ["findings", "evidence", "report", "artifacts"]:
            (ws / d).mkdir()
        (ws / "journal.md").write_text("# Journal\n\n")
        (ws / "config.md").write_text(
            "# Config\n\n"
            f"## Environment\nSAST results: {fixtures}\n\n"
            "## Scope\nSafety mode: Autonomous\nJournal: reasoning\n\n"
            "## Profiles\n- openshift-operator\n"
        )

        # Step 1: start_assessment — validates, loads profiles, returns context
        result = await start_assessment(str(ws))
        assert "Assessment ready" in result
        assert "OpenShift Operator" in result
        assert "coordinator" in result.lower()

        # Step 2: ingest SARIF from the path in the config
        ingest_result = await ingest_sarif_directory(str(fixtures))
        assert "3 SARIF file(s)" in ingest_result

        # Verify: findings ingested
        findings = await list_findings()
        assert "6 finding(s)" in findings

        # Verify: journal captured startup + ingestion
        journal = await read_journal()
        assert "Assessment started" in journal
        assert "Ingested" in journal

        # Verify: status reflects everything
        status = await get_status()
        assert "pending: 6" in status
