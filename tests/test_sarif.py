"""Tests for the SARIF parser and ingest_sarif MCP tool."""

import json
from pathlib import Path

import pytest

from scout import mcp_server
from scout.ingestion.sarif import _deduplicate_variants, parse_sarif
from scout.mcp_server import get_status, ingest_sarif, ingest_sarif_directory, init_workspace, list_findings

FIXTURES = Path(__file__).parent / "fixtures"
SAMPLE = Path(__file__).parent.parent / "sample" / "sast-results"


class TestParseSemgrep:
    def test_finds_all_results(self):
        findings = parse_sarif(str(FIXTURES / "semgrep.sarif"))
        assert len(findings) == 3

    def test_source_is_tool_name(self):
        findings = parse_sarif(str(FIXTURES / "semgrep.sarif"))
        assert all(f["source"] == "semgrep" for f in findings)

    def test_severity_from_security_severity(self):
        findings = parse_sarif(str(FIXTURES / "semgrep.sarif"))
        cmd_injection = findings[0]
        assert cmd_injection["severity"] == "critical"
        eval_injection = findings[1]
        assert eval_injection["severity"] == "high"

    def test_severity_fallback_to_level(self):
        findings = parse_sarif(str(FIXTURES / "semgrep.sarif"))
        best_practice = findings[2]
        assert best_practice["severity"] == "medium"

    def test_cwe_from_tags(self):
        findings = parse_sarif(str(FIXTURES / "semgrep.sarif"))
        assert findings[0]["cwe"] == "CWE-78"
        assert findings[1]["cwe"] == "CWE-95"
        assert findings[2]["cwe"] == ""

    def test_location_format(self):
        findings = parse_sarif(str(FIXTURES / "semgrep.sarif"))
        assert findings[0]["location"] == "app/views.py:42"
        assert findings[1]["location"] == "app/api.py:87"

    def test_title_from_message(self):
        findings = parse_sarif(str(FIXTURES / "semgrep.sarif"))
        assert "os.system()" in findings[0]["title"]

    def test_description_includes_rule_detail(self):
        findings = parse_sarif(str(FIXTURES / "semgrep.sarif"))
        assert "command injection" in findings[0]["description"].lower()


class TestParseCodeQL:
    def test_finds_all_results(self):
        findings = parse_sarif(str(FIXTURES / "codeql.sarif"))
        assert len(findings) == 2

    def test_source_is_codeql(self):
        findings = parse_sarif(str(FIXTURES / "codeql.sarif"))
        assert all(f["source"] == "CodeQL" for f in findings)

    def test_cwe_from_external_tag(self):
        findings = parse_sarif(str(FIXTURES / "codeql.sarif"))
        sql = findings[0]
        assert sql["cwe"] == "CWE-089"

    def test_path_injection_severity(self):
        findings = parse_sarif(str(FIXTURES / "codeql.sarif"))
        path_inj = findings[1]
        assert path_inj["severity"] == "high"

    def test_location(self):
        findings = parse_sarif(str(FIXTURES / "codeql.sarif"))
        assert findings[0]["location"] == "pkg/db/queries.go:134"


class TestParseMinimal:
    def test_handles_no_rules(self):
        findings = parse_sarif(str(FIXTURES / "minimal.sarif"))
        assert len(findings) == 1

    def test_no_location(self):
        findings = parse_sarif(str(FIXTURES / "minimal.sarif"))
        assert findings[0]["location"] == ""

    def test_no_cwe(self):
        findings = parse_sarif(str(FIXTURES / "minimal.sarif"))
        assert findings[0]["cwe"] == ""

    def test_title_from_message(self):
        findings = parse_sarif(str(FIXTURES / "minimal.sarif"))
        assert findings[0]["title"] == "A vulnerability was found"

    def test_default_severity(self):
        findings = parse_sarif(str(FIXTURES / "minimal.sarif"))
        assert findings[0]["severity"] == "medium"


class TestMultiRun:
    def test_multi_run_combines_findings(self, tmp_path):
        multi = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "tool-a"}},
                    "results": [{"ruleId": "A1", "message": {"text": "Finding A"}}],
                },
                {
                    "tool": {"driver": {"name": "tool-b"}},
                    "results": [
                        {"ruleId": "B1", "message": {"text": "Finding B1"}},
                        {"ruleId": "B2", "message": {"text": "Finding B2"}},
                    ],
                },
            ],
        }
        path = tmp_path / "multi.sarif"
        path.write_text(json.dumps(multi))

        findings = parse_sarif(str(path))
        assert len(findings) == 3
        sources = {f["source"] for f in findings}
        assert sources == {"tool-a", "tool-b"}


class TestDeduplicateVariants:
    def _make(self, rule_id: str, location: str, description: str = "") -> tuple[dict, str]:
        return ({"location": location, "description": description, "title": rule_id}, rule_id)

    def test_variant_pair_keeps_more_detailed(self):
        findings = [
            self._make("tool/rule", "file.go:10", description="detailed " * 20),
            self._make("tool/rule-simple", "file.go:10", description="short"),
        ]
        result = _deduplicate_variants(findings)
        assert len(result) == 1
        assert result[0]["title"] == "tool/rule"

    def test_unrelated_rules_same_location_kept(self):
        findings = [
            self._make("tool/sql-injection", "file.go:10"),
            self._make("tool/path-traversal", "file.go:10"),
        ]
        result = _deduplicate_variants(findings)
        assert len(result) == 2

    def test_variant_pair_plus_distinct_rule(self):
        findings = [
            self._make("tool/rule", "file.go:10", description="detailed " * 20),
            self._make("tool/rule-simple", "file.go:10", description="short"),
            self._make("tool/other-rule", "file.go:10"),
        ]
        result = _deduplicate_variants(findings)
        assert len(result) == 2
        titles = {f["title"] for f in result}
        assert titles == {"tool/rule", "tool/other-rule"}

    def test_prefix_without_boundary_not_merged(self):
        findings = [
            self._make("tool/auth", "file.go:10"),
            self._make("tool/authorization", "file.go:10"),
        ]
        result = _deduplicate_variants(findings)
        assert len(result) == 2

    def test_no_location_passes_through(self):
        findings = [
            ({"location": "", "description": "a", "title": "r1"}, "r1"),
            ({"location": "", "description": "b", "title": "r1-simple"}, "r1-simple"),
        ]
        result = _deduplicate_variants(findings)
        assert len(result) == 2

    def test_single_finding_at_location(self):
        findings = [self._make("tool/rule", "file.go:10")]
        result = _deduplicate_variants(findings)
        assert len(result) == 1

    def test_beagle_sample(self):
        sarif_path = SAMPLE / "beagle--cluster-logging-operator.sarif"
        if not sarif_path.exists():
            pytest.skip("beagle sample not available")
        findings = parse_sarif(str(sarif_path))
        assert len(findings) == 60


@pytest.fixture(autouse=True)
def _reset_workspace():
    mcp_server._active_workspace = None
    yield
    mcp_server._active_workspace = None


@pytest.fixture
async def ws(tmp_path):
    await init_workspace(str(tmp_path / "test"), "SARIF Test")
    return tmp_path / "test"


class TestIngestSarifMCP:
    async def test_ingests_semgrep(self, ws):
        result = await ingest_sarif(str(FIXTURES / "semgrep.sarif"))
        assert "3 finding(s)" in result
        assert "semgrep" in result

        findings = await list_findings()
        assert "3 finding(s)" in findings

    async def test_ingests_codeql(self, ws):
        result = await ingest_sarif(str(FIXTURES / "codeql.sarif"))
        assert "2 finding(s)" in result
        assert "CodeQL" in result

    async def test_deduplication(self, ws):
        await ingest_sarif(str(FIXTURES / "semgrep.sarif"))
        result = await ingest_sarif(str(FIXTURES / "semgrep.sarif"))
        assert "duplicate" in result.lower()

        findings = await list_findings()
        assert "3 finding(s)" in findings

    async def test_journals_ingestion(self, ws):
        await ingest_sarif(str(FIXTURES / "semgrep.sarif"))
        from scout.mcp_server import read_journal

        journal = await read_journal()
        assert "Ingested" in journal
        assert "semgrep" in journal

    async def test_missing_file(self, ws):
        result = await ingest_sarif("/nonexistent/path.sarif")
        assert "Error" in result
        assert "not found" in result

    async def test_invalid_json(self, ws, tmp_path):
        bad = tmp_path / "bad.sarif"
        bad.write_text("not json {{{")
        result = await ingest_sarif(str(bad))
        assert "Error" in result
        assert "not valid JSON" in result

    async def test_status_after_ingest(self, ws):
        await ingest_sarif(str(FIXTURES / "semgrep.sarif"))
        status = await get_status()
        assert "pending: 3" in status


class TestIngestSarifDirectory:
    async def test_discovers_sarif_files(self, ws):
        result = await ingest_sarif_directory(str(FIXTURES))
        assert "3 SARIF file(s)" in result
        assert "semgrep.sarif" in result
        assert "codeql.sarif" in result
        assert "minimal.sarif" in result

    async def test_ingests_all_findings(self, ws):
        await ingest_sarif_directory(str(FIXTURES))
        findings = await list_findings()
        assert "6 finding(s)" in findings

    async def test_empty_directory(self, ws, tmp_path):
        empty = tmp_path / "empty"
        empty.mkdir()
        result = await ingest_sarif_directory(str(empty))
        assert "No SARIF files" in result

    async def test_missing_directory(self, ws):
        result = await ingest_sarif_directory("/nonexistent/path")
        assert "Error" in result
