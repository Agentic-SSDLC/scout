# OpenShift Operator

Security testing profile for Kubernetes operators and controllers deployed on OpenShift clusters.

MCP: mango

## Prerequisites

Before testing, verify the assessment target exists on the cluster. The Environment section names the operator and namespace.

1. **Namespace exists.** Run:
   ```
   oc get namespace {namespace} --kubeconfig /tmp/scout/cred-{credential_id}.kubeconfig
   ```
   If the namespace does not exist, the assessment cannot proceed.

2. **Operator pods are running.** Run:
   ```
   oc get pods -n {namespace} --kubeconfig /tmp/scout/cred-{credential_id}.kubeconfig
   ```
   At least one pod related to the operator must exist. If the namespace is empty or has no operator-related pods, the assessment cannot proceed.

Do not require a ClusterServiceVersion (CSV) — system operators managed by the platform (e.g., cluster-monitoring-operator, openshift-apiserver) may not be installed via OLM. The namespace and running pods are sufficient to confirm the target exists.

## Overview

Operators extend the Kubernetes API with custom resources and reconciliation loops. They typically run with elevated RBAC permissions — often cluster-scoped — and handle sensitive operations: secret management, certificate rotation, network configuration, storage provisioning. A compromised or misconfigured operator inherits every permission granted to its service account, making operators high-value targets with outsized blast radius relative to typical workloads.

The threat model centers on three axes: what the operator can do (RBAC blast radius), what it exposes (admission webhooks, custom resource validation, API surfaces), and how it runs (container privileges, network access, mounted secrets).

Mango is the primary tool for OpenShift operator assessments — it provides specialized scanning, active reconnaissance, attack path validation, log analysis, and persistence testing capabilities designed for Kubernetes/OpenShift environments. Explore all of Mango's available tools to ensure full coverage.

**Tester setup:** Before testing, call `set_kubeconfig("/tmp/scout/cred-{credential_id}.kubeconfig")` so Mango uses the correct credential for all subsequent calls.

## Attack Surface

- **RBAC permissions** are the primary blast radius indicator. Enumerate what the operator's service account can access — particularly `create`/`update`/`delete` on secrets, configmaps, roles, clusterroles, and custom resources. Cluster-wide wildcard permissions on sensitive resource types are the highest-priority findings.
- **Admission webhooks** (validating and mutating) are a direct code execution path triggered by API requests. A vulnerable webhook can be exploited by any user who can create the resource it watches.
- **Custom Resource Definitions** define the operator's input surface. Fields that accept arbitrary strings, URLs, file paths, or resource references are potential injection points — especially when they end up in shell commands, HTTP requests, or filesystem operations in the reconciliation loop.
- **Container security context** — privileged containers, host mounts, root execution, dangerous capabilities, writable filesystems all increase the impact of any code-level vulnerability.
- **Network exposure** — can the operator reach other namespaces, the node network, external endpoints, or the metadata service?
- **Secrets and credentials** — what secrets does the operator mount or access, and are any exposed in logs?

## Normal vs. Concerning Behavior

Concerning patterns:
- ClusterRole with `*` verbs on `secrets`, `configmaps`, or `*` resources
- `privileged: true` or `SYS_ADMIN` capability
- `hostPID`, `hostNetwork`, or `hostPath` volume mounts
- Webhook configurations scoped to all API groups or resource types
- CRD fields accepting URLs or paths without validation
- Service account with `cluster-admin` binding
- No resource limits on operator pods

Expected patterns:
- Namespace-scoped roles with explicit verb lists on specific resources
- `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`
- Liveness/readiness probes, network policies restricting egress
- Leader election using Lease objects

## Assessment Methodology

### 1. Reconnaissance — parallel(3)

Map the operator's blast radius before testing anything. Understand what it can do, how it runs, and what it exposes. Use all available scanning tools — examine what's available and use everything relevant.

Focus areas:
- RBAC permissions and whether they're excessive for what the operator actually does
- Container security posture of the operator's pods
- Network isolation of the operator namespace
- Secrets accessible to the operator

After each scan, cross-reference results with the environment config to separate operator-specific findings from general cluster issues.

### 2. Targeted Analysis — parallel(2)

Based on reconnaissance, drill into the highest-risk areas:

- Map the operator's CRDs to its controllers, understand webhook configurations, and calculate full blast radius
- Cross-reference runtime findings with SAST results — a code injection in the context of a cluster-admin service account is a different severity than one in a viewer-scoped service
- Check tenant isolation if the operator manages resources across namespaces

### 3. Active Validation — sequential

Prove findings are exploitable. Do not dry-run — execute tests live within scope unless the scope config says otherwise. Call `check_scope` before each active operation.

**Signal observation is mandatory for active tests.** Any test that creates, modifies, or deletes cluster resources MUST bracket the action with `k8s_mark`/`k8s_collect` to capture out-of-band effects:
1. Call `k8s_mark(namespaces="target-ns,related-ns")` — watch the namespaces in the blast radius
2. Perform the action (create CR, deploy pod, modify RBAC)
3. Call `k8s_collect()` — capture pod logs, events, health changes
4. Examine collected signals for crash events, cross-namespace effects, credential leaks in logs, unexpected pod restarts

This captures side effects the action's direct response doesn't show — a CR creation might succeed (200 OK) but trigger a reconciler crash, a secret leak in logs, or an event in a different namespace.

- Deploy ephemeral pods for in-cluster probing to test whether misconfigurations are actually exploitable
- Validate multi-step attack chains end-to-end — Mango has templates for common operator attack chains including container escape, RBAC escalation, secret exfiltration, network pivoting, lateral movement, and persistence. Use these to prove that a chain of findings leads to real impact, not just theoretical risk.
- Test whether a compromised operator can establish persistent access via RBAC backdoors, webhook manipulation, or OLM tampering — Mango can test for these persistence mechanisms
- Attempt privilege escalation through the operator's RBAC permissions

Log reasoning after each attempt: what you expected, what happened, and what it means.

### 4. Cross-Referencing — parallel(2)

Connect findings across sources — this is where the assessment creates value beyond any single tool:

- **Runtime + code.** A privileged container running vulnerable code is worse than either finding alone. Always check if SAST results show exploitable code in the context of a runtime misconfiguration.
- **Attack chains.** Connect individual findings into multi-step exploitation paths with evidence at each step.
- **Logs + source.** Application logs reveal which code paths are exercised. Cross-reference with SAST findings to identify what inputs trigger vulnerable paths.

Record correlations as journal entries. These connections are the most valuable output.

## Coverage Criteria

An adequate assessment should cover:
- RBAC permissions mapped and analyzed for blast radius
- CRDs reviewed for input validation (tested if SAST flagged relevant code)
- Webhook configurations assessed for scope and bypass potential
- Container security posture assessed
- Secrets exposure checked (pod specs and application logs — Mango can scan logs for leaked credentials, API tokens, and private keys)
- At least one attack path fully traced from initial access to impact with evidence
- Operator logs reviewed for information disclosure (reconciliation errors, stack traces with dependency versions, credential values in debug output)
- SAST findings cross-referenced with runtime posture
