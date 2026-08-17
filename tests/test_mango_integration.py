"""Integration tests for the Mango → Scout workflow.

Simulates the assessment flow described in the OpenShift operator profile:
Claude calls Mango tools, reasons about results, and bridges them into
Scout's workspace. Uses canned Mango output instead of a live cluster.

These tests verify the workspace plumbing works correctly when called in
the sequence the profile prescribes. Live cluster tests can be added
alongside these later — mocks catch regressions in CI, live tests catch
real-world integration issues.
"""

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
    log_journal,
    read_journal,
    update_finding,
)

# --- Canned Mango outputs (representative samples from real scans) ---

MANGO_SCAN_RBAC_OUTPUT = """\
RBAC Analysis for namespace example-operator-system:

CRITICAL: ServiceAccount 'example-operator-controller-manager' has ClusterRole \
with wildcard verbs on secrets (can read/modify any secret in any namespace)
  ClusterRoleBinding: example-operator-manager-rolebinding
  ClusterRole: example-operator-manager-role
  Rules: [*, secrets, *] [*, configmaps, *]

IMPORTANT: ServiceAccount 'example-operator-controller-manager' can create \
ClusterRoles and ClusterRoleBindings (privilege escalation path)
  Rule: [create update, clusterroles clusterrolebindings, *]

MODERATE: Default service account in namespace has automounted token
  ServiceAccount: default
  AutomountServiceAccountToken: true
"""

MANGO_SCAN_PODS_OUTPUT = """\
Pod Security Analysis for namespace example-operator-system:

CRITICAL: Pod 'example-operator-controller-manager-7b9f4' runs as root
  Container: manager
  SecurityContext: runAsNonRoot=false, readOnlyRootFilesystem=false
  Capabilities: NET_RAW, SYS_PTRACE

MODERATE: Pod 'example-operator-controller-manager-7b9f4' has no resource limits
  Container: manager
  Resources: requests={}, limits={}
"""

MANGO_PROVE_EXPLOIT_OUTPUT = """\
Attack Path Validation: RBAC Escalation via Secret Access

Step 1: Read secrets in target namespace
  Command: oc get secrets -n production --as=system:serviceaccount:...
  Result: SUCCESS - 14 secrets accessible including TLS certs and pull secrets

Step 2: Extract service account token
  Command: oc get secret example-sa-token -n production -o jsonpath='{.data.token}' --as=...
  Result: SUCCESS - token decoded, valid for 24h

Conclusion: CONFIRMED - operator SA can access production secrets and extract \
credentials for lateral movement
"""


@pytest.fixture(autouse=True)
def _reset_workspace():
    mcp_server._active_workspace = None
    yield
    mcp_server._active_workspace = None


@pytest.fixture
async def assessment(tmp_path):
    """Set up a workspace with configs simulating an operator assessment."""
    ws = tmp_path / "operator-assessment"
    await init_workspace(str(ws), "Operator Assessment")

    (ws / "config.md").write_text(
        "# Config\n\n"
        "## Environment\n"
        "OpenShift 4.14 cluster at api.cluster.example.com:6443\n"
        "example-operator in namespace example-operator-system\n\n"
        "## Scope\n"
        "Safety mode: Autonomous\n\n"
        "Allowed: namespace example-operator-system, operator CRDs\n"
        "Excluded: kube-system, openshift-* namespaces, other tenants\n"
        "Prohibited: deleting production CRs, modifying other operators' RBAC\n\n"
        "## Profiles\n- openshift-operator\n"
    )
    await load_profiles()

    return ws


class TestReconnaissancePhase:
    """Simulate Claude processing Mango reconnaissance results."""

    async def test_rbac_scan_creates_findings(self, assessment):
        await log_journal(
            "Starting RBAC reconnaissance with scan_rbac",
            action_type="decision",
            details="Profile says to start with scan_rbac to map blast radius",
        )

        # Claude examines Mango's scan_rbac output and creates findings
        await add_finding(
            "Operator SA has wildcard access to secrets",
            "critical", "mango",
            description=(
                "ServiceAccount example-operator-controller-manager has ClusterRole "
                "with wildcard verbs on secrets. Can read/modify any secret in any namespace. "
                "This is excessive — the operator only needs secrets in its own namespace."
            ),
            location="ClusterRole: example-operator-manager-role",
            cwe="CWE-250",
        )
        await add_finding(
            "Operator SA can escalate privileges via RBAC",
            "high", "mango",
            description=(
                "SA can create ClusterRoles and ClusterRoleBindings, "
                "enabling privilege escalation to cluster-admin."
            ),
            location="ClusterRole: example-operator-manager-role",
            cwe="CWE-269",
        )

        await log_journal(
            "RBAC scan complete — 2 actionable findings from Mango results",
            action_type="observation",
            details=(
                "Skipped the default SA automount finding (moderate, not specific to "
                "the operator under test). Focused on the operator's own SA permissions."
            ),
        )

        findings = await list_findings(source="mango")
        assert "2 finding(s)" in findings

    async def test_pod_scan_cross_references_with_sast(self, assessment):
        # Simulate a pre-existing SAST finding
        await add_finding(
            "Command injection in reconciler",
            "high", "semgrep",
            description="Unsanitized CRD field used in exec.Command()",
            location="pkg/controller/reconciler.go:142",
            cwe="CWE-78",
        )

        # Claude examines Mango's scan_pods output
        await add_finding(
            "Operator runs as root without read-only filesystem",
            "critical", "mango",
            description=(
                "Container 'manager' runs as root with writable filesystem. "
                "Combined with the command injection finding (f001), an attacker "
                "could execute arbitrary commands as root in the operator container."
            ),
            location="Pod: example-operator-controller-manager-7b9f4",
            cwe="CWE-250",
        )

        await log_journal(
            "Cross-referenced pod security with SAST findings",
            action_type="observation",
            details=(
                "SAST found command injection in reconciler.go:142. "
                "Mango confirms the container runs as root. "
                "Combined impact: code injection → root execution in operator pod."
            ),
        )

        findings = await list_findings()
        assert "2 finding(s)" in findings

        # Verify the Mango finding references the SAST finding
        detail = await get_finding("f002")
        assert "command injection" in detail.lower()
        assert "root" in detail.lower()


class TestValidationPhase:
    """Simulate Claude validating findings with active Mango tools."""

    async def test_scope_check_before_active_recon(self, assessment):
        scope_result = await check_scope(
            "example-operator-system",
            "Run prove_exploit to validate RBAC escalation path",
        )
        assert "Scope" in scope_result
        assert "example-operator-system" in scope_result

    async def test_prove_exploit_confirms_finding(self, assessment):
        # Create the initial finding from recon
        await add_finding(
            "Operator SA has wildcard access to secrets",
            "critical", "mango",
            description="SA can read any secret in any namespace",
            cwe="CWE-250",
        )

        # Check scope before active operation
        await check_scope("example-operator-system", "prove_exploit for RBAC escalation")

        await log_journal(
            "Validating secret access with prove_exploit",
            action_type="decision",
            details="Scope permits active testing in example-operator-system",
        )

        # Claude calls prove_exploit, gets MANGO_PROVE_EXPLOIT_OUTPUT, and confirms
        await update_finding(
            "f001", status="confirmed",
            evidence=MANGO_PROVE_EXPLOIT_OUTPUT,
            evidence_description="Mango prove_exploit confirmed secret access and lateral movement",
            evidence_type="poc_output",
        )

        finding = await get_finding("f001")
        assert "confirmed" in finding

        evidence_files = list((assessment / "evidence").iterdir())
        assert len(evidence_files) == 1
        evidence_content = evidence_files[0].read_text()
        assert "SECRET" in evidence_content.upper() or "secret" in evidence_content

    async def test_inconclusive_validation_logged(self, assessment):
        await add_finding(
            "Possible webhook bypass",
            "medium", "mango",
            description="Webhook may not validate all fields",
        )

        await log_journal(
            "Attempted webhook bypass — inconclusive",
            action_type="observation",
            details=(
                "Tested with malformed CR but webhook correctly rejected it. "
                "Would need to test additional field combinations. "
                "Keeping as 'pending' — not confirmed, not disproven."
            ),
        )

        finding = await get_finding("f001")
        assert "pending" in finding


class TestFullMangoWorkflow:
    """End-to-end simulation of the profile-guided assessment flow."""

    async def test_full_operator_assessment(self, assessment):
        # Phase 1: Reconnaissance
        await log_journal(
            "Beginning operator assessment per OpenShift operator profile",
            action_type="decision",
            details="Starting with RBAC and pod reconnaissance",
        )

        await add_finding(
            "Wildcard secret access", "critical", "mango",
            description="Operator SA can read all secrets cluster-wide",
            cwe="CWE-250",
        )
        await add_finding(
            "Runs as root", "high", "mango",
            description="Operator container runs as root without read-only fs",
            cwe="CWE-250",
        )
        await add_finding(
            "No network policy", "medium", "mango",
            description="No NetworkPolicy restricting operator egress",
        )

        # Phase 2: Cross-reference with SAST
        await add_finding(
            "Path traversal in CRD handler", "high", "semgrep",
            description="Unsanitized file path from CRD spec.config.path",
            location="pkg/controller/config.go:87",
            cwe="CWE-22",
        )

        await log_journal(
            "SAST path traversal + root container = elevated impact",
            action_type="observation",
            details=(
                "f004 (path traversal) runs in f002's context (root container). "
                "Attacker could read arbitrary files from the node via hostPath "
                "if the operator mounts any host directories."
            ),
        )

        # Phase 3: Validate critical finding
        await check_scope("example-operator-system", "prove_exploit for secret access")

        await update_finding(
            "f001", status="confirmed",
            evidence="prove_exploit output: 14 production secrets accessible",
            evidence_description="Confirmed secret access via SA impersonation",
            evidence_type="poc_output",
        )

        # Mark others based on evidence strength
        await update_finding("f002", status="validated")
        await update_finding("f003", status="validated")

        await log_journal(
            "Skipping active exploitation of path traversal — would require deploying test CR",
            action_type="skip",
            details="Out of time window. Recorded as pending with SAST + runtime correlation noted.",
        )

        # Verify workspace state
        status = await get_status()
        assert "confirmed: 1" in status
        assert "validated: 2" in status
        assert "pending: 1" in status

        journal = await read_journal()
        assert "RBAC" in journal or "reconnaissance" in journal
        assert "SAST" in journal or "path traversal" in journal
        assert "skip" in journal

        all_findings = await list_findings()
        assert "4 finding(s)" in all_findings

        evidence_files = list((assessment / "evidence").iterdir())
        assert len(evidence_files) >= 1
