# AppSec Recon Framework

AppSec Recon Framework is a lightweight reconnaissance and application security automation tool built for portfolio and training purposes. It combines TCP connect scanning, basic web misconfiguration checks, smart content fuzzing, and JSON/Markdown reporting.

The goal of this project is to demonstrate practical AppSec engineering skills: modular Python code, CLI design, safe defaults, structured findings, shell orchestration, and reporting that can be used by both humans and automation pipelines.

> Use this tool only against systems you own, local labs, or targets where you have explicit permission to test.

## Capabilities

- TCP port scanning for IP addresses, domains, and small CIDR ranges.
- Web checks on common HTTP/HTTPS ports.
- Detection of common exposed resources: `.env`, `.git/config`, `phpinfo.php`, `backup.sql`, `server-status`, Spring Actuator `/actuator/env`.
- CORS misconfiguration check using a controlled untrusted `Origin`.
- Basic security header review: CSP, HSTS, clickjacking protection, `X-Content-Type-Options`.
- Smart path fuzzing with a configurable wordlist.
- Client-side secret pattern detection in HTML and same-origin JavaScript, with redacted evidence.
- JSON and Markdown reports.
- Nuclei target list generation.
- Bash orchestration for `subfinder`, scanner execution, reporting, and Telegram summaries.

## Architecture

```text
appsec_framework/
  cli.py          # CLI parsing, scan orchestration, report writing
  network.py      # TCP connect scanner that does not require root privileges
  web.py          # CORS, headers, sensitive paths, JS secrets, smart fuzzer
  targets.py      # target, CIDR, and port range parsing
  models.py       # dataclass models for findings and scan results
  reporting.py    # JSON, Markdown, and Nuclei target output

scripts/
  run_scan.sh              # one-command scan wrapper
  demo_local.sh            # local intentionally vulnerable demo target
  pipeline_subfinder.sh    # subfinder -> scanner -> reports
  send_telegram.sh         # short Telegram notification from a JSON report

examples/
  vulnerable_demo_server.py # intentionally vulnerable local HTTP service

wordlists/
  common-web.txt           # starter wordlist for web content fuzzing

tests/
  test_targets.py          # tests for port parsing and CIDR safety limits
```

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Verify the setup:

```bash
python3 appsec_scan.py --help
python3 -B -m unittest discover -s tests
```

## Local Demo

The safest way to try the scanner is the local demo target:

```bash
scripts/demo_local.sh
```

The demo service listens on `127.0.0.1:8088` and intentionally exposes fake findings: `.env`, `.git/config`, permissive CORS, a fake JavaScript API key, and an `/admin` path for the fuzzer.

Example output:

```text
[+] 127.0.0.1                      tcp/8088  radan-http

[*] Starting web AppSec checks on 1 service(s)...
[web] discovered 200 http://127.0.0.1:8088/admin
[LOW] Missing Content-Security-Policy: http://127.0.0.1:8088
[HIGH] Permissive CORS policy: http://127.0.0.1:8088
[HIGH] Exposed Git repository metadata: http://127.0.0.1:8088/.git/config
[CRITICAL] Exposed environment file: http://127.0.0.1:8088/.env
[HIGH] Potential secret in client-side JavaScript: http://127.0.0.1:8088/static/app.js

[*] Scan summary
    Open ports:       1
    Issues:           7
    Discovered paths: 1
    Severity:         critical=1, high=3, low=3
```

Reports are written to `reports/`.

## Usage Examples

Scan a single domain:

```bash
python3 appsec_scan.py example.com --ports 80,443,8080
```

Generate JSON and Markdown reports:

```bash
python3 appsec_scan.py example.com \
  --ports 80,443,8080,8443 \
  --json-out reports/example.json \
  --markdown-out reports/example.md
```

Scan a small local network:

```bash
python3 appsec_scan.py 192.168.1.0/24 \
  --ports 22,80,443,8080 \
  --max-hosts 256
```

Run only TCP scanning:

```bash
python3 appsec_scan.py 10.0.0.5 --ports 1-1000 --no-web
```

Use a custom fuzzing wordlist:

```bash
python3 appsec_scan.py example.com \
  --ports 80,443 \
  --fuzz-wordlist wordlists/common-web.txt \
  --fuzz-limit 100
```

Use the wrapper script:

```bash
scripts/run_scan.sh example.com --ports 80,443,8080
```

## Subdomain Pipeline

If `subfinder` is installed:

```bash
scripts/pipeline_subfinder.sh example.com --ports 80,443,8080,8443
```

The pipeline:

1. Enumerates subdomains with `subfinder`.
2. Stores targets under `reports/`.
3. Passes the target file to the Python scanner.
4. Writes JSON and Markdown reports.
5. Generates a Nuclei target list.
6. Sends a Telegram summary when `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` are configured.

## Report Format

The JSON report has four main sections:

- `open_ports`: discovered TCP services.
- `issues`: AppSec findings with severity, evidence, and remediation guidance.
- `discovered_paths`: paths discovered by the smart fuzzer.
- `errors`: non-fatal module errors.

Example finding:

```json
{
  "id": "cors_misconfiguration",
  "title": "Permissive CORS policy",
  "severity": "high",
  "target": "127.0.0.1",
  "url": "http://127.0.0.1:8088",
  "evidence": "Origin https://evil.example received Access-Control-Allow-Origin: https://evil.example; credentials=true.",
  "recommendation": "Restrict CORS to trusted origins and avoid reflecting arbitrary Origin values."
}
```

## What I Learned

- How TCP connect scanning works and why it is suitable for a non-root educational scanner.
- How to design a CLI that works for both manual use and automation pipelines.
- Why fuzzing needs a baseline request to reduce false positives from custom 200 responses.
- How to test CORS behavior with a controlled untrusted `Origin`.
- Why reports should provide useful evidence without spreading full secrets.
- How to separate scanner logic, reporting, and shell orchestration.

## My Contributions and Improvements

- Reworked the scanner into a modular Python package instead of a single script.
- Added safety controls: `--max-hosts`, network timeout, `--fuzz-limit`, and web checks only on likely HTTP ports.
- Implemented JSON/Markdown reporting and Nuclei target generation.
- Added a local intentionally vulnerable demo service for safe presentations.
- Added shell scripts for a practical recon workflow: enumeration, scanning, reporting, and notification.
- Separated machine-readable output from human-readable reports.

## Limitations

- This is not a replacement for Nmap, Nuclei, Burp Suite, or a full DAST platform.
- The scanner does not perform banner-based service fingerprinting yet.
- The bundled fuzzing wordlist is intentionally small.
- JavaScript secret detection is regex-based and may produce false positives.
- Web checks cover common misconfigurations, not deep business logic flaws.

## Roadmap

- Add banner grabbing and better service fingerprinting.
- Add an HTML report with severity filters.
- Add SARIF output for GitHub Security tab integration.
- Add optional Nuclei execution against generated targets.
- Add web service screenshots with Playwright.
- Add Docker and docker-compose for a reproducible demo.

## Testing

```bash
python3 -B -m unittest discover -s tests
PYTHONPYCACHEPREFIX=/tmp/appsec_pycache python3 -m compileall appsec_framework
```

## Ethics

This project is intended for learning, portfolio demonstration, and authorized security testing only. Do not scan third-party infrastructure without permission.
