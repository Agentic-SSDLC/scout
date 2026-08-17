"""Tests for the profile system."""

import pytest

from scout.profiles import list_profiles, load_profile


class TestLoadProfile:
    def test_load_existing(self):
        content = load_profile("openshift-operator")
        assert "# OpenShift Operator" in content
        assert "RBAC" in content

    def test_load_missing_raises(self):
        with pytest.raises(ValueError, match="Unknown profile"):
            load_profile("nonexistent-profile")

    def test_error_lists_available(self):
        with pytest.raises(ValueError, match="openshift-operator"):
            load_profile("nope")

    def test_contains_methodology(self):
        content = load_profile("openshift-operator")
        assert "Assessment Methodology" in content
        assert "Reconnaissance" in content
        assert "Targeted Analysis" in content
        assert "Active Validation" in content
        assert "Cross-Referencing" in content

    def test_methodology_is_goal_driven(self):
        content = load_profile("openshift-operator")
        assert "blast radius" in content.lower()
        assert "RBAC" in content
        assert "webhook" in content.lower()
        assert "CRD" in content

    def test_active_validation_is_live(self):
        content = load_profile("openshift-operator")
        assert "Do not dry-run" in content

    def test_contains_coverage_criteria(self):
        content = load_profile("openshift-operator")
        assert "Coverage Criteria" in content


class TestListProfiles:
    def test_returns_profiles(self):
        profiles = list_profiles()
        assert len(profiles) >= 1
        ids = [pid for pid, _ in profiles]
        assert "openshift-operator" in ids

    def test_includes_description(self):
        profiles = list_profiles()
        for pid, desc in profiles:
            if pid == "openshift-operator":
                assert "operator" in desc.lower() or "security" in desc.lower()
                break

    def test_no_wip_in_ids(self):
        profiles = list_profiles()
        ids = [pid for pid, _ in profiles]
        assert "openshift-operator-wip" not in ids
