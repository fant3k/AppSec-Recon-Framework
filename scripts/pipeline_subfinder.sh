#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <root-domain> [extra scanner args...]"
  echo "Example: $0 example.com --ports 80,443,8080"
  exit 1
fi

DOMAIN="$1"
shift
SAFE_DOMAIN="$(printf '%s' "${DOMAIN}" | tr -c 'A-Za-z0-9._-' '_')"

if ! command -v subfinder >/dev/null 2>&1; then
  echo "[-] subfinder is not installed."
  echo "    Install it from ProjectDiscovery, or pass targets directly to appsec_scan.py."
  exit 1
fi

STAMP="$(date -u +%Y%m%d_%H%M%S)"
REPORT_DIR="reports"
TARGETS_FILE="${REPORT_DIR}/subdomains_${SAFE_DOMAIN}_${STAMP}.txt"
JSON_OUT="${REPORT_DIR}/scan_${SAFE_DOMAIN}_${STAMP}.json"
MD_OUT="${REPORT_DIR}/scan_${SAFE_DOMAIN}_${STAMP}.md"
NUCLEI_TARGETS="${REPORT_DIR}/nuclei_targets_${SAFE_DOMAIN}_${STAMP}.txt"

mkdir -p "${REPORT_DIR}"

echo "[*] Enumerating subdomains for ${DOMAIN}"
subfinder -d "${DOMAIN}" -silent > "${TARGETS_FILE}"

# Python-сканер принимает обычный файл целей, поэтому subfinder остается
# заменяемой частью pipeline: при необходимости сюда можно подать любой другой
# источник доменов.
echo "[*] Scanning targets from ${TARGETS_FILE}"
python3 appsec_scan.py \
  --targets-file "${TARGETS_FILE}" \
  --json-out "${JSON_OUT}" \
  --markdown-out "${MD_OUT}" \
  --nuclei-targets "${NUCLEI_TARGETS}" \
  --acknowledge-authorization \
  "$@"

if [[ -n "${TELEGRAM_BOT_TOKEN:-}" && -n "${TELEGRAM_CHAT_ID:-}" ]]; then
  scripts/send_telegram.sh "${JSON_OUT}"
else
  echo "[*] Telegram variables are not set; skipping notification."
fi
