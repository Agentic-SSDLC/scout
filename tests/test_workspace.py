"""Tests for the workspace manager."""

import threading

import pytest

from scout import workspace


@pytest.fixture
def ws(tmp_path):
    return workspace.create(str(tmp_path / "test-assessment"), "Test Assessment")


class TestCreate:
    def test_creates_directory_structure(self, ws):
        assert (ws / "findings").is_dir()
        assert (ws / "evidence").is_dir()
        assert (ws / "report").is_dir()

    def test_creates_journal(self, ws):
        journal = ws / "journal.md"
        assert journal.exists()
        assert "Test Assessment" in journal.read_text()

    def test_idempotent(self, ws):
        ws2 = workspace.create(str(ws), "Test Assessment")
        assert ws == ws2


class TestLoad:
    def test_loads_valid_workspace(self, ws):
        loaded = workspace.load(str(ws))
        assert loaded == ws

    def test_rejects_nonexistent(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            workspace.load(str(tmp_path / "nope"))

    def test_rejects_incomplete(self, tmp_path):
        incomplete = tmp_path / "bad"
        incomplete.mkdir()
        (incomplete / "config").mkdir()
        with pytest.raises(ValueError, match="missing directories"):
            workspace.load(str(incomplete))


class TestFindings:
    def test_add_and_get(self, ws):
        f = workspace.add_finding(ws, "SQL Injection", "high", "semgrep",
                                  description="Found in login.py", cwe="CWE-89")
        assert f.id == "f001"
        assert f.severity == "high"

        loaded = workspace.get_finding(ws, "f001")
        assert loaded.title == "SQL Injection"
        assert loaded.cwe == "CWE-89"
        assert "login.py" in loaded.description

    def test_sequential_ids(self, ws):
        f1 = workspace.add_finding(ws, "First", "low", "manual")
        f2 = workspace.add_finding(ws, "Second", "high", "semgrep")
        assert f1.id == "f001"
        assert f2.id == "f002"

    def test_list_all(self, ws):
        workspace.add_finding(ws, "A", "high", "semgrep")
        workspace.add_finding(ws, "B", "low", "bandit")
        findings = workspace.list_findings(ws)
        assert len(findings) == 2

    def test_list_filtered_by_severity(self, ws):
        workspace.add_finding(ws, "A", "high", "semgrep")
        workspace.add_finding(ws, "B", "low", "bandit")
        findings = workspace.list_findings(ws, severity="high")
        assert len(findings) == 1
        assert findings[0].title == "A"

    def test_list_filtered_by_source(self, ws):
        workspace.add_finding(ws, "A", "high", "semgrep")
        workspace.add_finding(ws, "B", "low", "bandit")
        findings = workspace.list_findings(ws, source="bandit")
        assert len(findings) == 1
        assert findings[0].title == "B"

    def test_list_filtered_by_status(self, ws):
        workspace.add_finding(ws, "A", "high", "semgrep")
        workspace.update_finding(ws, "f001", status="confirmed")
        workspace.add_finding(ws, "B", "low", "bandit")
        findings = workspace.list_findings(ws, status="confirmed")
        assert len(findings) == 1
        assert findings[0].title == "A"

    def test_update(self, ws):
        workspace.add_finding(ws, "Test", "medium", "manual")
        updated = workspace.update_finding(ws, "f001", status="confirmed", severity="high")
        assert updated.status == "confirmed"
        assert updated.severity == "high"

        reloaded = workspace.get_finding(ws, "f001")
        assert reloaded.status == "confirmed"

    def test_get_nonexistent(self, ws):
        with pytest.raises(FileNotFoundError):
            workspace.get_finding(ws, "f999")

    def test_finding_persists_as_markdown(self, ws):
        workspace.add_finding(ws, "XSS", "medium", "semgrep", cwe="CWE-79")
        content = (ws / "findings" / "f001.md").read_text()
        assert "---" in content
        assert "title: XSS" in content
        assert "cwe: CWE-79" in content


class TestEvidence:
    def test_save_evidence(self, ws):
        workspace.add_finding(ws, "Test", "high", "manual")
        filename = workspace.save_evidence(ws, "f001", "PoC output", "HTTP 200 OK\n{\"admin\": true}")
        assert (ws / "evidence" / filename).exists()
        content = (ws / "evidence" / filename).read_text()
        assert "f001" in content
        assert "HTTP 200 OK" in content


class TestJournal:
    def test_log_and_read(self, ws):
        workspace.log_journal(ws, "Started assessment", action_type="decision")
        workspace.log_journal(ws, "Tested SQL injection on login", action_type="test",
                              agent="experimenter", details="Used sqlmap payload")

        journal = workspace.read_journal(ws)
        assert "Started assessment" in journal
        assert "Tested SQL injection on login" in journal
        assert "experimenter" in journal

    def test_journal_is_append_only(self, ws):
        workspace.log_journal(ws, "First entry")
        workspace.log_journal(ws, "Second entry")
        journal = workspace.read_journal(ws)
        assert journal.index("First entry") < journal.index("Second entry")


class TestStatus:
    def test_empty_workspace(self, ws):
        status = workspace.get_status(ws)
        assert status.total_findings == 0
        assert status.has_environment is False
        assert status.has_scope is False
        assert status.has_profile is False

    def test_with_findings_and_config(self, ws):
        workspace.add_finding(ws, "A", "high", "semgrep")
        workspace.add_finding(ws, "B", "low", "bandit")
        workspace.update_finding(ws, "f001", status="confirmed")

        (ws / "config.md").write_text("# Config\n\n## Environment\nTarget here\n\n## Scope\nRules here\n")

        status = workspace.get_status(ws)
        assert status.total_findings == 2
        assert status.findings["confirmed"] == 1
        assert status.findings["pending"] == 1
        assert status.has_environment is True
        assert status.has_scope is True
        assert status.has_profile is False


class TestConfig:
    def test_read_config(self, ws):
        (ws / "config.md").write_text("# Config\n\n## Environment\nDetails here.")
        content = workspace.read_config(ws)
        assert "Environment" in content

    def test_read_missing_config(self, ws):
        with pytest.raises(FileNotFoundError):
            workspace.read_config(ws)

    def test_validate_complete(self, ws):
        (ws / "config.md").write_text(
            "# Config\n\n## Environment\nTarget\n\n## Scope\nRules\n\n## Profiles\n- test\n"
        )
        problems = workspace.validate_config(ws)
        assert problems == []

    def test_validate_complete_singular_profile(self, ws):
        (ws / "config.md").write_text(
            "# Config\n\n## Environment\nTarget\n\n## Scope\nRules\n\n## Profile\n- test\n"
        )
        problems = workspace.validate_config(ws)
        assert problems == []

    def test_validate_missing_scope(self, ws):
        (ws / "config.md").write_text("# Config\n\n## Environment\nTarget\n\n## Profile\n- test\n")
        problems = workspace.validate_config(ws)
        assert any("Scope" in p for p in problems)

    def test_validate_missing_all(self, ws):
        (ws / "config.md").write_text("# Config\n")
        problems = workspace.validate_config(ws)
        assert any("Environment" in p for p in problems)
        assert any("Scope" in p for p in problems)
        assert any("Profile" in p for p in problems)

    def test_validate_no_config(self, ws):
        problems = workspace.validate_config(ws)
        assert any("config.md" in p for p in problems)

    def test_validate_empty_section(self, ws):
        (ws / "config.md").write_text("# Config\n\n## Environment\n\n## Scope\nRules here\n")
        problems = workspace.validate_config(ws)
        assert any("empty" in p and "Environment" in p for p in problems)

    def test_validate_duplicate_section(self, ws):
        (ws / "config.md").write_text(
            "# Config\n\n## Environment\nTarget\n\n## Scope\nRules\n\n## Scope\nMore rules\n"
        )
        problems = workspace.validate_config(ws)
        assert any("duplicate" in p and "SCOPE" in p for p in problems)

    def test_validate_profile_and_profiles(self, ws):
        (ws / "config.md").write_text(
            "# Config\n\n## Environment\nTarget\n\n## Scope\nRules\n\n"
            "## Profile\n- one\n\n## Profiles\n- two\n"
        )
        problems = workspace.validate_config(ws)
        assert any("ambiguous" in p for p in problems)

    def test_get_config_sections(self, ws):
        (ws / "config.md").write_text(
            "# Config\n\n## Environment\nTarget\n\n## Scope\nRules\n\n## Profiles\n- my-profile\n"
        )
        sections = workspace.get_config_sections(ws)
        assert "Environment" in sections
        assert "Scope" in sections
        assert "Profiles" in sections


class TestAtomicFindingId:
    def test_concurrent_add_finding_unique_ids(self, ws):
        results = []
        errors = []

        def add_one(index):
            try:
                f = workspace.add_finding(ws, f"Finding {index}", "medium", "test")
                results.append(f.id)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=add_one, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors, f"Errors during concurrent add: {errors}"
        assert len(set(results)) == 10, f"Duplicate IDs: {results}"

    def test_ids_reuse_gaps(self, ws):
        workspace.add_finding(ws, "First", "low", "test")
        workspace.add_finding(ws, "Second", "low", "test")
        (ws / "findings" / "f002.md").unlink()
        f3 = workspace.add_finding(ws, "Third", "low", "test")
        assert f3.id == "f002"


class TestJournalLocking:
    def test_concurrent_journal_appends(self, ws):
        errors = []

        def append_one(index):
            try:
                workspace.log_journal(ws, f"Entry {index}", action_type="test", agent="tester")
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=append_one, args=(i,)) for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors, f"Errors during concurrent append: {errors}"
        journal = workspace.read_journal(ws)
        for i in range(20):
            assert f"Entry {i}" in journal, f"Missing journal entry {i}"


class TestClassification:
    def test_default_empty(self, ws):
        f = workspace.add_finding(ws, "Test", "high", "manual")
        assert f.classification == ""

    def test_update_classification(self, ws):
        workspace.add_finding(ws, "Test", "high", "manual")
        updated = workspace.update_finding(ws, "f001", classification="vulnerability")
        assert updated.classification == "vulnerability"

        reloaded = workspace.get_finding(ws, "f001")
        assert reloaded.classification == "vulnerability"

    def test_classification_persists_in_frontmatter(self, ws):
        workspace.add_finding(ws, "Test", "high", "manual")
        workspace.update_finding(ws, "f001", classification="weakness")
        content = (ws / "findings" / "f001.md").read_text()
        assert "classification: weakness" in content

    def test_list_filtered_by_classification(self, ws):
        workspace.add_finding(ws, "Vuln", "high", "tester")
        workspace.add_finding(ws, "Weak", "low", "tester")
        workspace.update_finding(ws, "f001", classification="vulnerability")
        workspace.update_finding(ws, "f002", classification="weakness")

        vulns = workspace.list_findings(ws, classification="vulnerability")
        assert len(vulns) == 1
        assert vulns[0].title == "Vuln"

        weaks = workspace.list_findings(ws, classification="weakness")
        assert len(weaks) == 1
        assert weaks[0].title == "Weak"

    def test_unclassified_not_filtered(self, ws):
        workspace.add_finding(ws, "Unclassified", "low", "tester")
        workspace.add_finding(ws, "Classified", "high", "tester")
        workspace.update_finding(ws, "f002", classification="vulnerability")

        vulns = workspace.list_findings(ws, classification="vulnerability")
        assert len(vulns) == 1

        all_findings = workspace.list_findings(ws)
        assert len(all_findings) == 2


class TestCvss:
    def test_default_empty(self, ws):
        f = workspace.add_finding(ws, "Test", "high", "manual")
        assert f.cvss == ""

    def test_update_cvss(self, ws):
        workspace.add_finding(ws, "Test", "critical", "manual")
        cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H (10.0)"
        updated = workspace.update_finding(ws, "f001", cvss=cvss_vector)
        assert updated.cvss == cvss_vector

        reloaded = workspace.get_finding(ws, "f001")
        assert reloaded.cvss == cvss_vector

    def test_cvss_persists_in_frontmatter(self, ws):
        workspace.add_finding(ws, "Test", "critical", "manual")
        workspace.update_finding(ws, "f001", cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H (8.8)")
        content = (ws / "findings" / "f001.md").read_text()
        assert "cvss: CVSS:3.1" in content


class TestRelatedFindings:
    def test_default_empty(self, ws):
        f = workspace.add_finding(ws, "Test", "high", "manual")
        assert f.related_findings == ""

    def test_update_related_findings(self, ws):
        workspace.add_finding(ws, "Primary", "high", "planner")
        workspace.add_finding(ws, "Related SAST", "high", "CodeQL")
        updated = workspace.update_finding(ws, "f001", related_findings="f002")
        assert updated.related_findings == "f002"

        reloaded = workspace.get_finding(ws, "f001")
        assert reloaded.related_findings == "f002"

    def test_multiple_related(self, ws):
        workspace.add_finding(ws, "Primary", "high", "planner")
        workspace.add_finding(ws, "SAST 1", "high", "CodeQL")
        workspace.add_finding(ws, "SAST 2", "high", "Neon")
        workspace.update_finding(ws, "f001", related_findings="f002,f003")

        reloaded = workspace.get_finding(ws, "f001")
        assert reloaded.related_findings == "f002,f003"

    def test_persists_in_frontmatter(self, ws):
        workspace.add_finding(ws, "Test", "high", "manual")
        workspace.update_finding(ws, "f001", related_findings="f002,f003")
        content = (ws / "findings" / "f001.md").read_text()
        assert "related_findings: f002,f003" in content


class TestArtifactsDirectory:
    def test_artifacts_dir_created(self, ws):
        assert (ws / "artifacts").is_dir()
