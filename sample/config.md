# Config

## Environment

OpenShift cluster at `https://api.example-cluster.openshiftapps.com/`

Operator: **cluster-logging-operator** in namespace `openshift-logging`
Source Code: https://github.com/openshift/cluster-logging-operator (cloned in /work/target-repo/)
SAST results: `/work/testing/sast-results/`

The cluster-logging-operator deploys and manages the OpenShift logging stack. It reconciles ClusterLogForwarder CRs into collector (Vector) DaemonSets, log forwarding configuration, and supporting RBAC/services. It also manages LogFileMetricExporter CRs for per-node log metrics.

## Credentials

admin kubeconfig: ./admin.kubeconfig

Developer: dev_user/password123

Viewer: viewer_user <JWT>

## Scope

Safety mode: **Supervised**

Allowed targets:
- Namespace `openshift-logging` and all resources within it
- `ClusterLogForwarder`, `ClusterLogging`, and `LogFileMetricExporter` CRDs in any namespace
- Operator webhook endpoints and service account RBAC bindings
- DaemonSets, Deployments, Services, ConfigMaps, Secrets, RBAC resources, SecurityContextConstraints, and ServiceMonitors created by the operator

Excluded targets:
- `kube-system`, `default`, and other non-logging `openshift-*` namespaces
- Cluster infrastructure (etcd, API server, ingress controller)
- Other tenants' workloads and external services

Permitted actions:
- Read any in-scope resource
- Create test ClusterLogForwarder CRs with crafted spec fields (pipelines, outputs, inputs)
- Create test LogFileMetricExporter CRs
- Inspect RBAC bindings and service account permissions
- Examine generated pod specs, security contexts, volume mounts, and Vector configuration
- Attempt privilege escalation through CR spec manipulation
- Test output URL validation boundaries

Prohibited actions:
- Deleting production ClusterLogForwarder instances
- Modifying other operators' RBAC
- Anything causing cluster instability
- Exfiltrating credentials externally
- Sending logs to external endpoints outside the cluster

Escalation: stop and log in the journal. Do not proceed.

Journal: **reasoning** — log thinking and rationale at each decision point, not just actions.

Max iterations: 5

## Notes

The primary attack surface is the ClusterLogForwarder CR — it accepts user-specified output destinations (HTTP URLs, syslog endpoints, Kafka brokers), pipeline routing rules that select input sources (including audit and infrastructure logs), and TLS configuration with credential references. We're not confident the operator validates output URLs against SSRF or restricts which users can route sensitive log sources to arbitrary destinations.

The operator's reconciler creates cluster-scoped RBAC resources (ClusterRoles, ClusterRoleBindings) as part of reconciliation. Verify whether creating a ClusterLogForwarder CR can grant the requester privileges they don't already hold.

The operator runs collector pods as DaemonSets on every node — check whether those pods are adequately hardened (security context, capabilities, host access) given they process all cluster logs including potentially sensitive audit events.

## Profiles

- openshift-operator
