# Adding Tools to Scout

Scout integrates external security tools through two models: **co-loaded MCP plugins** for tools that have their own Claude Code integration, and **CLI wrappers** for tools invoked via subprocess. This guide covers both.

Tool integration works through the coordinator pattern — external tools are available to all sub-agents spawned by the coordinator.

## Model 1: Co-Loaded MCP Plugin (Mango)

When a tool runs as its own Claude Code MCP plugin, Claude has direct access to both Scout's tools and the external tool's tools in the same session. No wrapper code is needed — integration is through profile instructions.

### What to Build

1. **Submodule** — Add the tool as a git submodule in `tools/` and add `COPY`/install steps to the Containerfile.
2. **Launcher entry** — Add a `TOOL_COMMANDS` entry in `scout-run.sh` mapping the tool name to its MCP server command.
3. **Profile declaration** — Add `MCP: toolname` to relevant profiles so the launcher registers it.
4. **Profile methodology** — Add guidance to the profile describing what the tool helps test and when to use it. The MCP server instructions handle the result bridging protocol automatically.

### How Results Flow

```
Claude calls external tool's MCP tool
  → External tool returns results to Claude
    → Claude reasons about results (using profile guidance)
      → Claude calls Scout's add_finding / update_finding
        → Finding + evidence stored in workspace
        → Journal auto-logs the mechanical action
      → Claude calls log_journal for decisions/reasoning
```

### Journal Entries

- **Automatic:** `add_finding` and `update_finding` auto-log when findings are created or modified
- **Manual:** Claude calls `log_journal` to record why it chose this tool, what the results mean, and what it plans to investigate next

### Example

Mango (OpenShift security) and Plum (web application testing) both follow this pattern. No Python code in Scout wraps either tool — the profile is the integration. See [integrated-tools.md](integrated-tools.md) for details on each.

## Model 2: CLI Wrapper (nmap, oc)

For tools that don't have their own MCP server, Scout provides a subprocess wrapper and MCP tools to invoke them.

### What to Build

1. **Wrapper module** in `src/scout/tools/` — Async subprocess functions with timeout, output capture, and structured return values. Follow the pattern in `src/scout/tools/oc.py`.

2. **MCP tools** in `src/scout/mcp_server.py` — One or more `@mcp.tool()` functions that call the wrapper and return results. Include scope checking where appropriate.

3. **Profile section** — Tool guidance in the relevant profile, same as Model 1.

### Wrapper Pattern

```python
"""src/scout/tools/example.py"""
import asyncio
from typing import Any

async def run_example(*args: str, timeout: int = 60) -> dict[str, Any]:
    proc = await asyncio.create_subprocess_exec(
        "example-tool", *args,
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
```

### How Results Flow

```
Claude calls Scout MCP tool (e.g., run_nmap_scan)
  → Scout's MCP tool calls wrapper function
    → Wrapper runs subprocess, captures output
      → MCP tool returns output to Claude
        → Claude reasons about results (using profile guidance)
          → Claude calls add_finding / update_finding
```

### Journal Entries

Same as Model 1 — `add_finding` and `update_finding` auto-log, Claude uses `log_journal` for decisions.

### Example

The `oc` CLI wrapper follows this pattern — see [integrated-tools.md](integrated-tools.md) for details.

## Choosing a Model

| Question | MCP Plugin (Model 1) | CLI Wrapper (Model 2) |
|---|---|---|
| Does the tool have an MCP server? | Yes → use Model 1 | No → use Model 2 |
| Python code in Scout? | None (profile only) | Wrapper + MCP tools |
| Who invokes the tool? | Claude directly | Scout's MCP tool |
| Output format | Tool-dependent (text) | stdout/stderr capture |
| Setup complexity | Load both plugins | Install tool in container |

## Checklist for Adding a New Tool

**MCP plugin** (like Mango, Plum):
- [ ] Add as git submodule in `tools/`
- [ ] Add `COPY` and install steps to Containerfile
- [ ] Add `TOOL_COMMANDS` entry in `scout-run.sh`
- [ ] Add `MCP: toolname` to relevant profile(s)
- [ ] Add tool guidance to the profile methodology
- [ ] Document the tool in [integrated-tools.md](integrated-tools.md)

**CLI tool** (like oc, nmap):
- [ ] Add install steps to Containerfile
- [ ] Write wrapper in `src/scout/tools/`
- [ ] Add MCP tool(s) in `src/scout/mcp_server.py`
- [ ] Add tests for the wrapper
- [ ] No `MCP:` line needed — accessed through Scout's MCP tools
- [ ] Document the tool in [integrated-tools.md](integrated-tools.md)

## Keeping Integrations Current

External tools evolve independently of Scout. The design handles this in two ways:

**Profiles describe methodology, not tool names.** Profiles tell Claude *what to test and why* (e.g., "map the operator's RBAC blast radius"), not *which specific tool function to call*. When a tool adds new capabilities, Claude discovers them through the MCP tool list and matches them to the methodology goals. This means most tool updates require no Scout changes.

**The MCP server instructions handle tool discovery.** Claude is told to check what tools are available at session start rather than assuming a fixed set. New tools are picked up automatically if they're relevant to the assessment.

### When Scout Changes Are Needed

Not all updates are automatic. Scout profiles or skills should be updated when:

- A tool introduces a **fundamentally new capability category** that the profile's methodology doesn't cover (e.g., a new attack surface area). Add a new methodology section to the profile.
- A tool's output format changes enough that the **result bridging guidance** no longer makes sense. Update the workflow skill.
- A tool is **deprecated or replaced**. Remove references from profiles and skills.

### Maintenance Procedure

When an integrated tool releases changes:

1. Check if new capabilities map to existing methodology sections — if so, no Scout changes needed (Claude will discover and use them)
2. Check if any capability was removed or renamed — grep profiles and skills for stale references
3. If new capability categories were added, consider whether the profile's methodology should be expanded
4. Update canned test fixtures in `tests/test_mango_integration.py` if output formats changed
5. Run `pytest` to verify nothing broke structurally

Periodically (or before a Scout release):

1. Load both plugins and run a real assessment against a test cluster
2. Review the journal — did Claude use all relevant tool capabilities? Did it miss any?
3. Gaps in tool usage indicate the profile methodology needs expanding or the tool's MCP descriptions need improvement
