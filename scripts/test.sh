#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

python3 -B -m unittest discover -s tests -v
PYTHONPYCACHEPREFIX=/tmp/appsec_recon_pycache python3 -m compileall -q appsec_framework examples
