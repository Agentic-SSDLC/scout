#!/usr/bin/env bash
set -euo pipefail

# Scout launcher — reads workspace config, registers required MCP plugins, starts assessment.

usage() {
    echo "Usage: scout-run [--dry-run] [--from <step>] /path/to/workspace"
    echo ""
    echo "Options:"
    echo "  --dry-run      Show what would be done without executing"
    echo "  --from <step>  Resume from a specific step (skips earlier steps)"
    echo "  -h, --help     Show this help message"
    echo ""
    echo "Steps: start, preflight, credentials, ingest, plan, execute, analyze, coverage, report"
    echo ""
    echo "Environment:"
    echo "  SCOUT_DEBUG=true      Enable debug logging to workspace/scout-debug.log"
}

DRY_RUN=false
FROM_STEP=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        --from)
            FROM_STEP="$2"
            shift 2
            ;;
        *)
            break
            ;;
    esac
done

if [[ $# -eq 0 ]]; then
    usage
    exit 1
fi

if [[ ! -d "$1" ]]; then
    echo "Error: directory does not exist: $1"
    exit 1
fi

WORKSPACE="$(cd "$1" && pwd)"
CONFIG="$WORKSPACE/config.md"

if [[ ! -f "$CONFIG" ]]; then
    echo "Error: $CONFIG not found"
    exit 1
fi

LOCKFILE="$WORKSPACE/.scout.lock"
if [ -f "$LOCKFILE" ]; then
    echo "Error: another assessment is running on this workspace (lockfile: $LOCKFILE)"
    echo "If this is stale, remove it manually: rm $LOCKFILE"
    exit 1
fi
cleanup() {
    set +e
    rm -f "$LOCKFILE"
    [ -n "${PLUGIN_JSON_BAK:-}" ] && mv "$PLUGIN_JSON_BAK" "$PLUGIN_JSON" 2>/dev/null
    [ -n "${DEBUG_MONITOR_PID:-}" ] && kill $DEBUG_MONITOR_PID 2>/dev/null && wait $DEBUG_MONITOR_PID 2>/dev/null
}
trap cleanup EXIT
echo "$$" > "$LOCKFILE"

mkdir -p /tmp/scout
if [ ! -f ~/.claude.json ]; then
    echo '{"hasCompletedOnboarding":true,"numStartups":1,"migrationVersion":13,"opusProMigrationComplete":true,"sonnet1m45MigrationComplete":true,"projects":{"/":{"allowedTools":[],"hasTrustDialogAccepted":true}}}' > ~/.claude.json
fi

# --- Debug mode ---
DEBUG_LOG=""
if [[ "${SCOUT_DEBUG:-}" == "true" ]]; then
    DEBUG_LOG="$WORKSPACE/scout-debug.log"
    echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] Scout debug mode enabled" > "$DEBUG_LOG"
fi

debug_log() {
    if [[ -n "$DEBUG_LOG" ]]; then
        echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*" >> "$DEBUG_LOG"
    fi
}

# --- Debug monitor (background) ---
start_debug_monitor() {
    if [[ -z "$DEBUG_LOG" ]]; then return; fi
    (
        while true; do
            sleep 30
            debug_log "--- status check ---"
            debug_log "findings: $(ls "$WORKSPACE/findings/" 2>/dev/null | wc -l)"
            if [ -f "$WORKSPACE/test-plan.md" ]; then
                debug_log "test-plan: $(wc -l < "$WORKSPACE/test-plan.md") lines"
            fi
            for f in "$WORKSPACE/findings/"f*.md; do
                [ -f "$f" ] || continue
                status=$(grep "^status:" "$f" | cut -d' ' -f2)
                [ "$status" != "pending" ] && debug_log "  $(basename "$f" .md): $status"
            done
            debug_log "evidence: $(ls "$WORKSPACE/evidence/" 2>/dev/null | wc -l) files"
            if [ -f "$WORKSPACE/insights.md" ]; then
                debug_log "insights: $(wc -l < "$WORKSPACE/insights.md") lines"
            fi
            # Heartbeat: check if a sub-agent is actively working
            claude_dir="$HOME/.claude/projects"
            if [ -d "$claude_dir" ]; then
                latest_agent=$(find "$claude_dir" -path "*/subagents/*.jsonl" -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -1)
                if [ -n "$latest_agent" ]; then
                    agent_mtime=$(echo "$latest_agent" | cut -d' ' -f1 | cut -d. -f1)
                    now=$(date +%s)
                    age=$(( now - agent_mtime ))
                    agent_name=$(basename "$(echo "$latest_agent" | cut -d' ' -f2)")
                    agent_lines=$(wc -l < "$(echo "$latest_agent" | cut -d' ' -f2)" 2>/dev/null)
                    if [ "$age" -lt 120 ]; then
                        debug_log "heartbeat: $agent_name active (${age}s ago, ${agent_lines} lines)"
                    else
                        debug_log "heartbeat: $agent_name idle (${age}s since last write)"
                    fi
                fi
            fi
        done
    ) &
    DEBUG_MONITOR_PID=$!
    debug_log "monitor started (PID $DEBUG_MONITOR_PID)"
}

if ! command -v claude &>/dev/null; then
    echo "Error: claude CLI not found"
    exit 1
fi

SCOUT_DIR="$(cd "$(dirname "$0")" && pwd)"

# --- Parse profiles from config ---
parse_profiles() {
    local in_profiles=false
    while IFS= read -r line; do
        local upper
        upper=$(echo "$line" | tr '[:lower:]' '[:upper:]' | tr -d "'" | tr -s ' ')
        if [[ "$upper" == "## PROFILES" || "$upper" == "## PROFILE" ]]; then
            in_profiles=true
            continue
        fi
        if $in_profiles && [[ "$line" == "## "* ]]; then
            break
        fi
        if $in_profiles; then
            local stripped
            stripped=$(echo "$line" | sed 's/^[[:space:]]*-[[:space:]]*//' | tr -s ' ')
            stripped="${stripped## }"
            stripped="${stripped%% }"
            if [[ -n "$stripped" && "$stripped" != "<!--"* && "$stripped" != "_"* ]]; then
                echo "$stripped"
            fi
        fi
    done < "$CONFIG"
}

# --- Parse MCP plugins from a profile ---
parse_mcp() {
    local profile_file="$1"
    grep -i "^MCP:" "$profile_file" 2>/dev/null \
        | sed 's/^[Mm][Cc][Pp]:[[:space:]]*//' \
        | tr ',' '\n' \
        | tr -s ' ' \
        | sed 's/^ *//;s/ *$//' \
        | grep -v '^$' || true
}

# --- Collect required MCP plugins from profiles ---
debug_log "config: $CONFIG"
echo "Reading config: $CONFIG"
PROFILES=$(parse_profiles)
REQUIRED_TOOLS=""

for profile_id in $PROFILES; do
    profile_file="$SCOUT_DIR/src/scout/profiles/${profile_id}.md"
    if [ ! -f "$profile_file" ]; then
        echo "Warning: profile '$profile_id' not found at $profile_file"
        continue
    fi
    echo "Profile: $profile_id"
    debug_log "profile: $profile_id"
    tools=$(parse_mcp "$profile_file")
    if [ -n "$tools" ]; then
        REQUIRED_TOOLS="$REQUIRED_TOOLS $tools"
        echo "  MCP: $tools"
        debug_log "  mcp: $tools"
    fi
done

# --- Build permissions list ---
ALLOWED=("mcp__plugin_scout_scout__*" "Write" "Read" "Edit" "Bash" "Agent")
for tool in $REQUIRED_TOOLS; do
    ALLOWED+=("mcp__plugin_scout_${tool}__*")
done
SETTINGS='{"permissions":{"allow":['
for i in "${!ALLOWED[@]}"; do
    if [ "$i" -gt 0 ]; then SETTINGS+=','; fi
    SETTINGS+="\"${ALLOWED[$i]}\""
done
SETTINGS+=']}}'

# --- Tool registry ---
# Maps tool names to MCP server configs (injected into plugin.json at runtime).
# To add a new tool:
# 1. Add a case here returning a JSON object with command, args, and optional env
# 2. Add a pre-flight case below if the tool needs runtime checks
# 3. Add MCP: <tool-name> to the profile that uses it
resolve_tool_config() {
    local tool="$1"
    case "$tool" in
        mango)
            local mango_dir
            if [ -d "$SCOUT_DIR/tools/mango" ]; then
                mango_dir="$SCOUT_DIR/tools/mango"
            else
                mango_dir="/opt/scout/tools/mango"
            fi
            mango_dir="${MANGO_PATH:-$mango_dir}"
            echo "{\"command\":\"python3\",\"args\":[\"$mango_dir/mcp_server.py\"],\"env\":{\"PYTHONPATH\":\"$mango_dir\"}}"
            ;;
        plum)
            local plum_dir
            if [ -d "$SCOUT_DIR/tools/plum" ]; then
                plum_dir="$SCOUT_DIR/tools/plum"
            else
                plum_dir="/opt/scout/tools/plum"
            fi
            plum_dir="${PLUM_PATH:-$plum_dir}"
            echo "{\"command\":\"python3\",\"args\":[\"$plum_dir/mcp_server.py\"],\"env\":{\"PYTHONPATH\":\"$plum_dir\",\"PLUM_SCREENSHOT_DIR\":\"$WORKSPACE/evidence/screenshots\"}}"
            ;;
        *)
            echo ""
            ;;
    esac
}

# --- Pre-flight checks ---
for tool in $REQUIRED_TOOLS; do
    case "$tool" in
        mango)
            if ! command -v oc &>/dev/null; then
                echo "Error: oc CLI not found (required by Mango)"
                exit 1
            fi
            ;;
        plum)
            plum_dir=""
            if [ -d "$SCOUT_DIR/tools/plum" ]; then
                plum_dir="$SCOUT_DIR/tools/plum"
            else
                plum_dir="/opt/scout/tools/plum"
            fi
            plum_dir="${PLUM_PATH:-$plum_dir}"
            if [ ! -f "$plum_dir/mcp_server.py" ]; then
                echo "Error: Plum not found at $plum_dir (set PLUM_PATH to override)"
                exit 1
            fi
            if [ -f "$plum_dir/install-deps.sh" ]; then
                echo "Installing Plum dependencies..."
                sh "$plum_dir/install-deps.sh"
            fi
            ;;
    esac
done

# --- Inject profile-required tools into plugin.json ---
PLUGIN_JSON="$SCOUT_DIR/.claude-plugin/plugin.json"
PLUGIN_JSON_BAK=""
if [ -n "$REQUIRED_TOOLS" ]; then
    PLUGIN_JSON_BAK="$PLUGIN_JSON.bak"
    cp "$PLUGIN_JSON" "$PLUGIN_JSON_BAK"
    for tool in $REQUIRED_TOOLS; do
        config=$(resolve_tool_config "$tool")
        if [ -z "$config" ]; then
            echo "Warning: no config registered for tool '$tool' — skipping"
            continue
        fi
        echo "Adding $tool to plugin.json..."
        debug_log "injecting tool: $tool"
        python3 -c "
import json, sys
with open('$PLUGIN_JSON') as f:
    p = json.load(f)
p.setdefault('mcpServers', {})['$tool'] = json.loads(sys.argv[1])
with open('$PLUGIN_JSON', 'w') as f:
    json.dump(p, f, indent=2)
    f.write('\n')
" "$config"
    done
fi

# --- Start assessment ---
echo ""
if $DRY_RUN; then
    echo "Dry run complete."
    echo "  Settings: $SETTINGS"
    PROMPT="Run scout assessment at $WORKSPACE"
    if [[ -n "$FROM_STEP" ]]; then
        PROMPT="$PROMPT from step $FROM_STEP"
    fi
    echo "  Would start: claude --plugin-dir '$SCOUT_DIR' --agent scout:scout-coordinator --settings '...' -p \"$PROMPT\""
else
    echo "Starting assessment..."
    echo "  Permissions: ${ALLOWED[*]}"
    debug_log "permissions: ${ALLOWED[*]}"
    start_debug_monitor
    ARGS=(--plugin-dir "$SCOUT_DIR" --agent scout:scout-coordinator --settings "$SETTINGS" -p)
    if [[ "${SCOUT_DEBUG:-}" == "true" ]]; then
        ARGS+=(--verbose)
    fi
    PROMPT="Run scout assessment at $WORKSPACE"
    if [[ -n "$FROM_STEP" ]]; then
        PROMPT="$PROMPT from step $FROM_STEP"
        echo "  Resuming from: $FROM_STEP"
    fi
    claude "${ARGS[@]}" "$PROMPT"
    debug_log "assessment finished"
    echo "Assessment finished."
fi
