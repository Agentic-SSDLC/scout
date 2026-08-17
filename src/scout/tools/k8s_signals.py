"""Kubernetes signal observation — mark/collect pattern for pod logs, events, and pod health."""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass, field
from math import ceil
from pathlib import Path

from scout.tools.oc import KUBECONFIG_DIR, oc_exec

MAX_LOG_BYTES = 100 * 1024


@dataclass
class PodSnapshot:
    restart_count: int
    container_statuses: dict[str, str]


@dataclass
class EventSnapshot:
    uid: str
    count: int


@dataclass
class K8sMark:
    mono: float
    namespaces: list[str]
    label_selector: str
    kubeconfig: Path
    pod_health: dict[str, dict[str, PodSnapshot]] = field(default_factory=dict)
    events: dict[str, list[EventSnapshot]] = field(default_factory=dict)


_mark: K8sMark | None = None
_admin_kubeconfig: Path | None = None


async def _find_admin_kubeconfig() -> Path:
    global _admin_kubeconfig
    if _admin_kubeconfig is not None:
        return _admin_kubeconfig

    if not KUBECONFIG_DIR.is_dir():
        raise RuntimeError(
            f"No kubeconfig directory found at {KUBECONFIG_DIR}. "
            "Run oc_login to set up credentials first."
        )

    kubeconfigs = sorted(KUBECONFIG_DIR.glob("cred-*.kubeconfig"))
    if not kubeconfigs:
        raise RuntimeError(
            f"No credential kubeconfigs found in {KUBECONFIG_DIR}. "
            "Run oc_login to set up credentials first."
        )

    for kc in kubeconfigs:
        result = await oc_exec("auth", "can-i", "get", "pods", "--all-namespaces", kubeconfig=kc)
        if result["exit_code"] == 0 and result["stdout"].strip().lower() == "yes":
            _admin_kubeconfig = kc
            return kc

    raise RuntimeError(
        "No credential with admin-level access found. "
        "Signal observation requires an administrator credential. "
        "Run oc_login and oc_derive_role to set up an admin credential first."
    )


def _parse_pod_health(pods_json: str) -> dict[str, PodSnapshot]:
    data = json.loads(pods_json)
    result: dict[str, PodSnapshot] = {}
    for pod in data.get("items", []):
        name = pod["metadata"]["name"]
        total_restarts = 0
        statuses: dict[str, str] = {}
        for cs in pod.get("status", {}).get("containerStatuses", []):
            total_restarts += cs.get("restartCount", 0)
            state = cs.get("state", {})
            state_name = next(iter(state), "unknown")
            statuses[cs["name"]] = state_name
        for cs in pod.get("status", {}).get("initContainerStatuses", []):
            total_restarts += cs.get("restartCount", 0)
            state = cs.get("state", {})
            state_name = next(iter(state), "unknown")
            statuses[cs["name"]] = state_name
        result[name] = PodSnapshot(restart_count=total_restarts, container_statuses=statuses)
    return result


def _parse_events(events_json: str) -> list[EventSnapshot]:
    data = json.loads(events_json)
    result: list[EventSnapshot] = []
    for event in data.get("items", []):
        uid = event["metadata"]["uid"]
        count = event.get("count", 1)
        result.append(EventSnapshot(uid=uid, count=count))
    return result


async def _get_pod_health(kubeconfig: Path, namespace: str, label_selector: str = "") -> dict[str, PodSnapshot]:
    args = ["get", "pods", "-n", namespace, "-o", "json"]
    if label_selector:
        args.extend(["-l", label_selector])
    result = await oc_exec(*args, kubeconfig=kubeconfig)
    if result["exit_code"] != 0:
        raise RuntimeError(f"Failed to get pods in {namespace}: {result['stderr']}")
    return _parse_pod_health(result["stdout"])


async def _get_events(kubeconfig: Path, namespace: str) -> list[EventSnapshot]:
    result = await oc_exec("get", "events", "-n", namespace, "-o", "json", kubeconfig=kubeconfig)
    if result["exit_code"] != 0:
        raise RuntimeError(f"Failed to get events in {namespace}: {result['stderr']}")
    return _parse_events(result["stdout"])


async def mark(namespaces: list[str], label_selector: str = "") -> str:
    global _mark

    kubeconfig = await _find_admin_kubeconfig()

    pod_health: dict[str, dict[str, PodSnapshot]] = {}
    events: dict[str, list[EventSnapshot]] = {}

    for ns in namespaces:
        pod_health[ns] = await _get_pod_health(kubeconfig, ns, label_selector)
        events[ns] = await _get_events(kubeconfig, ns)

    _mark = K8sMark(
        mono=time.monotonic(),
        namespaces=namespaces,
        label_selector=label_selector,
        kubeconfig=kubeconfig,
        pod_health=pod_health,
        events=events,
    )

    lines = ["Mark set."]
    for ns in namespaces:
        pods = pod_health[ns]
        pod_names = sorted(pods.keys())
        lines.append(f"  {ns}: {len(pods)} pod(s)")
        for pn in pod_names:
            lines.append(f"    {pn}")
    return "\n".join(lines)


async def _collect_logs_for_pod(kubeconfig: Path, namespace: str, pod_name: str, since_seconds: int) -> str:
    result = await oc_exec(
        "logs", pod_name,
        "-n", namespace,
        "--all-containers",
        "--prefix",
        f"--since={since_seconds}s",
        kubeconfig=kubeconfig,
        timeout=60,
    )
    if result["exit_code"] != 0:
        return f"[error reading logs for {pod_name}: {result['stderr']}]"

    output = result["stdout"]
    if not output:
        return ""

    if len(output.encode("utf-8", errors="replace")) > MAX_LOG_BYTES:
        output = output.encode("utf-8", errors="replace")[:MAX_LOG_BYTES].decode("utf-8", errors="replace")
        output += "\n[truncated — output exceeded 100KB]"

    return output


def _diff_events(
    before: list[EventSnapshot], after_json: str
) -> list[dict[str, str]]:
    before_map = {e.uid: e.count for e in before}
    after_data = json.loads(after_json)
    new_events: list[dict[str, str]] = []

    for event in after_data.get("items", []):
        uid = event["metadata"]["uid"]
        count = event.get("count", 1)
        old_count = before_map.get(uid)

        if old_count is None or count > old_count:
            kind = event.get("involvedObject", {}).get("kind", "")
            obj_name = event.get("involvedObject", {}).get("name", "")
            reason = event.get("reason", "")
            message = event.get("message", "")
            etype = event.get("type", "Normal")
            ts = event.get("lastTimestamp") or event.get("eventTime") or ""
            new_events.append({
                "timestamp": ts,
                "type": etype,
                "reason": reason,
                "object": f"{kind}/{obj_name}" if kind else obj_name,
                "message": message,
            })

    return new_events


def _diff_pod_health(
    before: dict[str, PodSnapshot], after: dict[str, PodSnapshot]
) -> list[str]:
    changes: list[str] = []
    all_pods = sorted(set(before) | set(after))
    for pod_name in all_pods:
        old = before.get(pod_name)
        new = after.get(pod_name)
        if old is None and new is not None:
            changes.append(f"{pod_name}: new pod appeared")
            continue
        if old is not None and new is None:
            changes.append(f"{pod_name}: pod disappeared")
            continue
        if old is not None and new is not None:
            if new.restart_count > old.restart_count:
                delta = new.restart_count - old.restart_count
                changes.append(f"{pod_name}: restarts {old.restart_count} → {new.restart_count} (+{delta})")
            for cname in sorted(set(old.container_statuses) | set(new.container_statuses)):
                old_state = old.container_statuses.get(cname, "absent")
                new_state = new.container_statuses.get(cname, "absent")
                if old_state != new_state:
                    changes.append(f"{pod_name}/{cname}: {old_state} → {new_state}")
    return changes


async def collect() -> str:
    global _mark
    if _mark is None:
        raise RuntimeError("No mark is set — call k8s_mark first.")

    m = _mark
    elapsed = ceil(time.monotonic() - m.mono) + 5
    sections: list[str] = []

    for ns in m.namespaces:
        ns_lines: list[str] = [f"=== Namespace: {ns} ==="]
        has_content = False

        # --- Logs ---
        pod_names = sorted(m.pod_health.get(ns, {}).keys())
        if pod_names:
            log_tasks = [_collect_logs_for_pod(m.kubeconfig, ns, pn, elapsed) for pn in pod_names]
            log_results = await asyncio.gather(*log_tasks, return_exceptions=True)
            log_lines: list[str] = []
            for pn, log_out in zip(pod_names, log_results, strict=True):
                if isinstance(log_out, Exception):
                    log_lines.append(f"[error reading logs for {pn}: {log_out}]")
                elif log_out:
                    log_lines.append(log_out)
            if log_lines:
                ns_lines.append("")
                ns_lines.append("--- Pod Logs ---")
                ns_lines.extend(log_lines)
                has_content = True

        # --- Events ---
        try:
            events_result = await oc_exec("get", "events", "-n", ns, "-o", "json", kubeconfig=m.kubeconfig)
            if events_result["exit_code"] != 0:
                ns_lines.append("")
                ns_lines.append("--- Events ---")
                ns_lines.append(f"[error reading events: {events_result['stderr']}]")
                has_content = True
            else:
                new_events = _diff_events(m.events.get(ns, []), events_result["stdout"])
                if new_events:
                    ns_lines.append("")
                    ns_lines.append("--- Events ---")
                    for ev in new_events:
                        line = f"{ev['timestamp']} {ev['type']} {ev['reason']} {ev['object']}: {ev['message']}"
                        ns_lines.append(line)
                    has_content = True
        except Exception as e:
            ns_lines.append("")
            ns_lines.append("--- Events ---")
            ns_lines.append(f"[error reading events: {e}]")
            has_content = True

        # --- Pod Health ---
        try:
            current_health = await _get_pod_health(m.kubeconfig, ns, m.label_selector)
            health_changes = _diff_pod_health(m.pod_health.get(ns, {}), current_health)
            if health_changes:
                ns_lines.append("")
                ns_lines.append("--- Pod Health Changes ---")
                ns_lines.extend(health_changes)
                has_content = True
        except Exception as e:
            ns_lines.append("")
            ns_lines.append("--- Pod Health Changes ---")
            ns_lines.append(f"[error reading pod health: {e}]")
            has_content = True

        if not has_content:
            ns_lines.append("(no changes)")

        sections.append("\n".join(ns_lines))

    _mark = None
    return "\n\n".join(sections)


def clear_mark() -> str:
    global _mark
    if _mark is None:
        return "No mark was set."
    _mark = None
    return "Mark cleared."
