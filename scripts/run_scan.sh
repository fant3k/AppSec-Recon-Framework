#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <target|cidr|domain> [extra scanner args...]"
  echo "Example: $0 scanme.nmap.org --ports 80,443 --markdown-out reports/scan.md"
  exit 1
fi

TARGET="$1"
shift

STAMP="$(date -u +%Y%m%d_%H%M%S)"
REPORT_DIR="reports"
JSON_OUT="${REPORT_DIR}/scan_${STAMP}.json"
MD_OUT="${REPORT_DIR}/scan_${STAMP}.md"
NUCLEI_TARGETS="${REPORT_DIR}/nuclei_targets_${STAMP}.txt"

mkdir -p "${REPORT_DIR}"

# Wrapper фиксирует имена артефактов для одного запуска. Это удобно в demo и CI:
# JSON, Markdown и список Nuclei targets всегда относятся к одному timestamp.
python3 appsec_scan.py "${TARGET}" \
  --json-out "${JSON_OUT}" \
  --markdown-out "${MD_OUT}" \
  --nuclei-targets "${NUCLEI_TARGETS}" \
  "$@"

echo
echo "[*] Artifacts"
echo "    JSON:    ${JSON_OUT}"
echo "    Markdown:${MD_OUT}"
echo "    Nuclei:  ${NUCLEI_TARGETS}"
