# Testing Signals

## Problem

When a tester agent performs an action — submitting a crafted Custom Resource, sending an injection payload, attempting a privilege escalation — the direct response (HTTP status, command output, API error) tells only part of the story. The interesting security evidence is often **out-of-band**: side effects that happen elsewhere in the system as a consequence of the action.

Without observing these side effects, the tester is flying with a massive blindspot. A crafted CR that crashes the operator, an injection payload that triggers an error in the application logs, an escalation attempt that generates RBAC denial events in another namespace — none of these are visible in the direct response.

## Design

Scout uses a **mark/collect** pattern inspired by [mcp-log-server](../mcp-log-server/). Before acting, the tester marks the current state. After acting, it collects everything that changed. The diff between mark and collect is the signal.

Only one tester agent runs at a time. This ensures the observation window contains only the effects of the current agent's action — no cross-talk from concurrent agents.

### Signal sources (Kubernetes)

The first target environment is Kubernetes/OpenShift. Three signal sources:

**1. Pod logs**

Container stdout/stderr from watched pods. After an action, logs reveal whether the payload was processed, what code path was hit, whether it triggered errors or stack traces. The mark records a timestamp; collection pulls logs since that timestamp via `oc logs --since-time=`.

If the tester expects a new pod to appear (e.g., from a CR submission), it queries for that pod separately using existing tools and pulls its full logs. The signal tools watch pods that already exist at mark time.

**2. Cluster events**

Kubernetes events across watched namespaces. Events capture pod scheduling, image pulls, RBAC denials, webhook rejections, warnings, and errors. After submitting a CR, events tell the tester whether the operator attempted to create resources, whether admission controllers rejected anything, whether pods failed to schedule.

Events also capture crash-related signals: `Killing`, `BackOff`, `OOMKilling`, `Failed`. This makes events a primary source for crash detection alongside explicit pod health tracking.

The mark records a timestamp; collection pulls events since that timestamp.

**3. Pod health**

Restart counts and pod statuses across watched namespaces. This detects crashes that might not generate dramatic events — a pod that exits and restarts cleanly (exit code 0) increments its restart count but may not produce a `BackOff` event. It also detects pods entering `CrashLoopBackOff` or being `OOMKilled`.

The mark snapshots per-pod restart counts and container statuses. Collection computes the delta: which pods restarted, which changed status, which containers were terminated.

### Multi-namespace observation

All signal sources operate across a set of namespaces, not a single one. The tester specifies which namespaces to watch based on its understanding of the target's blast radius. An operator in `operator-ns` that manages workloads in `tenant-1` and `tenant-2` requires watching all three namespaces — an action in one may produce signals in the others.

Each signal in the collected output is tagged with its source namespace.

## MCP tools

Three tools, following the mcp-log-server vocabulary:

### `k8s_mark`

Begin an observation window. Snapshots current state across specified namespaces.

**Arguments:**
- `namespaces` — comma-separated list of namespaces to watch
- `label_selectors` (optional) — label selector to narrow which pods to watch for logs and health (e.g., `app=my-operator`). Events are always collected namespace-wide.

**What it snapshots:**
- Current timestamp (for log and event collection)
- Per-pod restart counts and container statuses across watched namespaces (filtered by label selector if provided)

**Behavior:**
- Replaces any existing mark (only one mark exists at a time)
- Returns a summary of what is being watched: namespaces, pod count, pod names

### `k8s_collect`

Harvest signals since the mark. Returns everything that changed.

**Returns (grouped by namespace):**
- New pod log lines per container
- New events
- Pod health deltas: restart count changes, status transitions, terminated containers with exit codes and reasons

**Behavior:**
- Clears the mark after collection
- If no mark is set, returns an error

**Output limits:**
- Log output capped per container (similar to mcp-log-server's 100KB limit) to avoid flooding the context

### `k8s_clear_mark`

Discard the current mark without collecting. Used when the tester needs to reset its observation window — e.g., after an action that it knows produced irrelevant noise, or when changing the set of watched namespaces.

## Agent workflow

The tester agent brackets every action with mark/collect:

```
1. k8s_mark(namespaces="operator-ns,tenant-1,tenant-2")
2. (perform action — submit CR, send request, run PoC)
3. k8s_collect()
4. (reason about direct response + collected signals)
5. (repeat from 1, or conclude)
```

The agent's instructions tell it:
- Always mark before acting and collect after
- Look for crash signals (restart count deltas, BackOff events) — these may indicate a DoS vulnerability or an unhandled code path worth investigating
- Look for error logs that reveal internal paths, dependency versions, or credential leaks
- Look for events in namespaces OTHER than where the action was performed — cross-namespace effects are high-signal
- If collected signals are empty, that's also information: the action had no observable side effects

## Future signal sources

The mark/collect pattern is target-specific. When Scout supports other target types, each gets its own signal tools:

- **Host/RHEL targets** — systemd journal entries, process list changes, file modifications. Analogous to `host_mark`/`host_collect`.
- **Remote log files** — already solved by mcp-log-server for web applications on VMs.

No premature abstraction — each target type's signal tools are designed for that environment's observability surface.
