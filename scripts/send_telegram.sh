#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <json-report>"
  exit 1
fi

REPORT="$1"

if [[ -z "${TELEGRAM_BOT_TOKEN:-}" || -z "${TELEGRAM_CHAT_ID:-}" ]]; then
  echo "[-] TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID must be set."
  exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "[-] curl is required to send Telegram notifications."
  exit 1
fi

# В Telegram отправляется только агрегированная статистика. Полный отчет может
# содержать чувствительные URL и evidence, поэтому его лучше хранить локально
# или в защищенном CI artifact storage.
SUMMARY="$(python3 - "$REPORT" <<'PY'
import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
issues = report.get("issues", [])
open_ports = report.get("open_ports", [])
paths = report.get("discovered_paths", [])
counts = {}
for issue in issues:
    counts[issue.get("severity", "unknown")] = counts.get(issue.get("severity", "unknown"), 0) + 1
severity = ", ".join(f"{key}={value}" for key, value in sorted(counts.items())) or "none"
print(
    "AppSec scan finished\\n"
    f"Open ports: {len(open_ports)}\\n"
    f"Issues: {len(issues)} ({severity})\\n"
    f"Discovered paths: {len(paths)}"
)
PY
)"

curl -sS \
  -X POST "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage" \
  -d "chat_id=${TELEGRAM_CHAT_ID}" \
  --data-urlencode "text=${SUMMARY}" >/dev/null

echo "[*] Telegram notification sent."
