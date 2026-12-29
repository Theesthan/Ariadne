#!/usr/bin/env bash
# PostToolUse feedback hook. It must never block the agent: it returns at once.
#  - Only an edit to backend Python starts the backend suite; any other edit is a no-op.
#  - The suite runs detached, its stdio closed, so the hook's pipes close immediately.
#  - One run at a time: a lock directory skips a new run while one is going.
#  - The last finished result is reported, so feedback still arrives on the next edit.
payload=$(cat)
root=${CLAUDE_PROJECT_DIR:-$(cd "$(dirname "$0")/../.." && pwd)}
state=${ARIADNE_HOOK_STATE:-${TMPDIR:-/tmp}/ariadne-hook}
mkdir -p "$state" 2>/dev/null || exit 0

[ -f "$state/last" ] && echo "[hook] last backend run: $(cat "$state/last")"

file=$(printf '%s' "$payload" | python -c 'import json,sys
try: print((json.load(sys.stdin).get("tool_input") or {}).get("file_path", "").replace(chr(92), "/"))
except Exception: print("")' 2>/dev/null)
case "$file" in
  */backend/*.py|backend/*.py) ;;
  *) exit 0 ;;
esac
command -v pytest >/dev/null 2>&1 && [ -d "$root/backend/tests" ] || exit 0
mkdir "$state/lock" 2>/dev/null || { echo "[hook] backend tests already running"; exit 0; }

nohup bash -c '
  cd "$1/backend" || exit 0
  if pytest -q >"$2/pytest.log" 2>&1; then echo "PASS" >"$2/last"; else echo "FAIL, see $2/pytest.log" >"$2/last"; fi
  rmdir "$2/lock"
' _ "$root" "$state" </dev/null >/dev/null 2>&1 &
echo "[hook] backend tests started in the background"
exit 0
