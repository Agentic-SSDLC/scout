"""Async wrapper around the oc (OpenShift) CLI."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any

KUBECONFIG_DIR = Path(os.environ.get("SCOUT_KUBECONFIG_DIR", "/tmp/scout"))


def kubeconfig_path(credential_id: str) -> Path:
    """Return the kubeconfig file path for a given credential ID."""
    return KUBECONFIG_DIR / f"cred-{credential_id}.kubeconfig"


async def oc_exec(*args: str, kubeconfig: str | Path | None = None, timeout: int = 30) -> dict[str, Any]:
    """Run an oc command with optional kubeconfig. Always skips TLS verification."""
    cmd = ["oc", *args, "--insecure-skip-tls-verify"]
    if kubeconfig:
        cmd.append(f"--kubeconfig={kubeconfig}")

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.communicate()
        return {"stdout": "", "stderr": "command timed out", "exit_code": -1}

    return {
        "stdout": stdout.decode().strip(),
        "stderr": stderr.decode().strip(),
        "exit_code": proc.returncode,
    }


async def login(
    server: str,
    credential_id: str,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    """Authenticate against an OpenShift cluster and write a kubeconfig file."""
    kc = kubeconfig_path(credential_id)
    kc.parent.mkdir(parents=True, exist_ok=True)

    args = ["login", server]
    if token:
        args.append(f"--token={token}")
    elif username and password:
        args.extend([f"--username={username}", f"--password={password}"])
    else:
        return {"stdout": "", "stderr": "either token or username+password required", "exit_code": 1}

    return await oc_exec(*args, kubeconfig=kc)


async def whoami(credential_id: str) -> dict[str, Any]:
    """Return the identity associated with a credential."""
    return await oc_exec("whoami", kubeconfig=kubeconfig_path(credential_id))


async def derive_role(credential_id: str) -> dict[str, Any]:
    """Derive a high-level role from targeted can-i checks.

    Returns a role classification:
      cluster-admin, admin, editor, viewer, or minimal.
    """
    kc = kubeconfig_path(credential_id)

    checks = [
        ("cluster-admin", ["auth", "can-i", "*", "*", "--all-namespaces"]),
        ("admin", ["auth", "can-i", "*", "*"]),
        ("editor", ["auth", "can-i", "create", "deployments"]),
        ("viewer", ["auth", "can-i", "get", "pods"]),
    ]

    for role, args in checks:
        result = await oc_exec(*args, kubeconfig=kc)
        if result["exit_code"] == 0 and result["stdout"].strip().lower() == "yes":
            return {"role": role, "stdout": result["stdout"], "stderr": result["stderr"], "exit_code": 0}

    return {"role": "minimal", "stdout": "", "stderr": "", "exit_code": 0}
