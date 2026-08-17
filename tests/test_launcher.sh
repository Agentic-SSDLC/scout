#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LAUNCHER="$SCRIPT_DIR/../scout-run.sh"
PROFILES_DIR="$SCRIPT_DIR/../src/scout/profiles"

PASS=0
FAIL=0

setup_workspace() {
    local ws
    ws=$(mktemp -d)
    mkdir -p "$ws"/{findings,evidence,report}
    echo "# Journal" > "$ws/journal.md"
    echo "$ws"
}

check() {
    if echo "$2" | grep -q "$3"; then
        echo "  PASS: $1"; PASS=$((PASS + 1))
    else
        echo "  FAIL: $1 — expected '$3'"; FAIL=$((FAIL + 1))
    fi
}

check_absent() {
    if echo "$2" | grep -q "$3"; then
        echo "  FAIL: $1 — unexpected '$3'"; FAIL=$((FAIL + 1))
    else
        echo "  PASS: $1"; PASS=$((PASS + 1))
    fi
}

echo "Test 1: Operator profile detects mango"
WS=$(setup_workspace)
printf '# Config\n\n## Environment\nTarget\n\n## Scope\nAuto\n\n## Profiles\n- openshift-operator\n' > "$WS/config.md"
OUT=$("$LAUNCHER" --dry-run "$WS" 2>&1)
check "finds profile" "$OUT" "openshift-operator"
check "detects mango" "$OUT" "MCP: mango"
check "registers scout" "$OUT" "mcp add scout"
check "registers mango" "$OUT" "mcp add mango"
check "dry run completes" "$OUT" "Dry run complete"
rm -rf "$WS"

echo "Test 2: Missing config fails"
WS=$(setup_workspace)
set +e
OUT=$("$LAUNCHER" --dry-run "$WS" 2>&1)
RC=$?
set -e
if [ "$RC" -eq 0 ]; then
    echo "  FAIL: should have exited with error"; FAIL=$((FAIL + 1))
else
    check "reports error" "$OUT" "not found"
fi
rm -rf "$WS"

echo "Test 3: Profile without tools"
WS=$(setup_workspace)
printf '# Test No Tools\n\nNo tool requirements.\n' > "$PROFILES_DIR/test-no-tools.md"
printf '# Config\n\n## Environment\nTarget\n\n## Scope\nAuto\n\n## Profiles\n- test-no-tools\n' > "$WS/config.md"
OUT=$("$LAUNCHER" --dry-run "$WS" 2>&1)
check "finds profile" "$OUT" "test-no-tools"
check_absent "no mango" "$OUT" "mcp add mango"
rm -f "$PROFILES_DIR/test-no-tools.md"
rm -rf "$WS"

echo "Test 4: Agent Teams mode"
WS=$(setup_workspace)
printf '# Config\n\n## Environment\nTarget\n\n## Scope\nAuto\n\n## Profiles\n- openshift-operator\n' > "$WS/config.md"
OUT=$(SCOUT_AGENT_TEAMS=true "$LAUNCHER" --dry-run "$WS" 2>&1)
check "detects agent teams" "$OUT" "Agent Teams"
check "dry run completes" "$OUT" "Dry run complete"
rm -rf "$WS"

echo "Test 5: No Agent Teams by default"
WS=$(setup_workspace)
printf '# Config\n\n## Environment\nTarget\n\n## Scope\nAuto\n\n## Profiles\n- openshift-operator\n' > "$WS/config.md"
OUT=$("$LAUNCHER" --dry-run "$WS" 2>&1)
check_absent "no agent teams" "$OUT" "Agent Teams"
rm -rf "$WS"

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
