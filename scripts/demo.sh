#!/usr/bin/env bash
# End-to-end demo: boot the pipeline, fire the two interesting scenarios,
# and print what the pipeline decided.
set -euo pipefail
PORT="${PORT:-8000}"
BASE="http://127.0.0.1:${PORT}"

echo "▸ starting PRISM on :${PORT}"
PRISM_PORT="$PORT" PRISM_RATE=2 prism serve >/tmp/prism-demo.log 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true' EXIT

for _ in $(seq 30); do
  curl -sf "$BASE/api/health" >/dev/null 2>&1 && break
  sleep 0.5
done

echo "▸ firing a prompt-injection alert"
curl -sf -X POST "$BASE/api/scenarios/prompt_injection_alert" >/dev/null
echo "▸ firing a three-stage exfiltration chain"
curl -sf -X POST "$BASE/api/scenarios/exfil_chain"  >/dev/null
sleep 6

python3 "$(dirname "$0")/demo_report.py" "$BASE"

echo
echo "▸ dashboard: $BASE   (ctrl-c to stop)"
wait $PID
