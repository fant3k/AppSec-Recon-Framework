#!/usr/bin/env bash
set -euo pipefail

STAMP="$(date -u +%Y%m%d_%H%M%S)"
REPORT_DIR="reports"
JSON_OUT="${REPORT_DIR}/demo_${STAMP}.json"
MD_OUT="${REPORT_DIR}/demo_${STAMP}.md"
PYTHON_BIN="${PYTHON_BIN:-python3}"

mkdir -p "${REPORT_DIR}"

# Demo target запускается локально и завершается через trap. Так можно безопасно
# проверить web-модули без внешних целей и без ручной остановки сервера.
"${PYTHON_BIN}" examples/vulnerable_demo_server.py &
SERVER_PID="$!"
trap 'kill "${SERVER_PID}" >/dev/null 2>&1 || true' EXIT

sleep 1
if ! kill -0 "${SERVER_PID}" >/dev/null 2>&1; then
  echo "[-] Demo server did not start."
  wait "${SERVER_PID}" || true
  exit 1
fi

"${PYTHON_BIN}" appsec_scan.py 127.0.0.1 \
  --ports 8088 \
  --json-out "${JSON_OUT}" \
  --markdown-out "${MD_OUT}" \
  --fuzz-limit 50

echo
echo "[*] Demo reports"
echo "    JSON:     ${JSON_OUT}"
echo "    Markdown: ${MD_OUT}"
