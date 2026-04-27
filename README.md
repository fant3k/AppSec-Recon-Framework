# AppSec Recon Framework

AppSec Recon Framework — учебный, но практически ориентированный инструмент для первичной разведки веб-сервисов. Проект объединяет TCP connect scanning, базовые AppSec-проверки, smart fuzzing скрытых путей и генерацию отчетов в JSON/Markdown.

Цель проекта — показать не только знание уязвимостей, но и инженерный подход к security automation: CLI, модульная структура, безопасные лимиты, отчеты для pipeline и демонстрационный локальный стенд.

> Важно: инструмент предназначен только для систем, которыми вы владеете, локальных лабораторий или целей, на тестирование которых у вас есть явное разрешение.

## Что делает инструмент

- Сканирует TCP-порты у IP, доменов и небольших CIDR-диапазонов.
- Определяет web-порты и запускает поверх них AppSec-проверки.
- Ищет типовые misconfiguration: открытые `.env`, `.git/config`, `phpinfo.php`, `backup.sql`, `server-status`, Spring Actuator `/actuator/env`.
- Проверяет CORS на отражение недоверенного `Origin`.
- Проверяет базовые security headers: CSP, HSTS, clickjacking protection, `X-Content-Type-Options`.
- Делает smart fuzzing скрытых путей по wordlist.
- Ищет секретоподобные строки в HTML и same-origin JavaScript, не записывая полный секрет в отчет.
- Формирует JSON, Markdown и список URL для дальнейшего запуска Nuclei.
- Поддерживает bash-оркестрацию с `subfinder` и Telegram summary.

## Архитектура

```text
appsec_framework/
  cli.py          # CLI, запуск модулей и сбор итогового результата
  network.py      # TCP connect scanner без root-прав
  web.py          # CORS, headers, sensitive paths, JS secrets, smart fuzzer
  targets.py      # разбор targets, CIDR и port ranges
  models.py       # dataclass-модели findings и scan result
  reporting.py    # JSON, Markdown и Nuclei target list

scripts/
  run_scan.sh              # быстрый запуск с готовыми артефактами
  demo_local.sh            # локальная уязвимая demo-цель
  pipeline_subfinder.sh    # subfinder -> scanner -> reports
  send_telegram.sh         # краткое Telegram-уведомление по JSON-отчету

examples/
  vulnerable_demo_server.py # намеренно уязвимый локальный HTTP-сервис

wordlists/
  common-web.txt           # небольшой стартовый wordlist для fuzzing

tests/
  test_targets.py          # тесты парсинга портов и CIDR safety limit
```

## Быстрый старт

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Проверить, что проект запускается:

```bash
python3 appsec_scan.py --help
python3 -B -m unittest discover -s tests
```

## Локальная демонстрация

Самый безопасный способ посмотреть работу проекта — запустить локальный demo target:

```bash
scripts/demo_local.sh
```

Demo-сервер поднимается на `127.0.0.1:8088` и специально отдает несколько небезопасных ответов: fake `.env`, fake `.git/config`, permissive CORS, JS-файл с fake API key и `/admin` для fuzzing.

Пример вывода:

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

Отчеты сохраняются в `reports/`.

## Примеры использования

Скан одного домена:

```bash
python3 appsec_scan.py example.com --ports 80,443,8080
```

Скан с JSON и Markdown отчетами:

```bash
python3 appsec_scan.py example.com \
  --ports 80,443,8080,8443 \
  --json-out reports/example.json \
  --markdown-out reports/example.md
```

Скан небольшой локальной сети:

```bash
python3 appsec_scan.py 192.168.1.0/24 \
  --ports 22,80,443,8080 \
  --max-hosts 256
```

Только TCP-сканирование без web-модулей:

```bash
python3 appsec_scan.py 10.0.0.5 --ports 1-1000 --no-web
```

Свой wordlist для fuzzing:

```bash
python3 appsec_scan.py example.com \
  --ports 80,443 \
  --fuzz-wordlist wordlists/common-web.txt \
  --fuzz-limit 100
```

Запуск через wrapper с готовыми артефактами:

```bash
scripts/run_scan.sh example.com --ports 80,443,8080
```

## Pipeline с subfinder

Если установлен `subfinder`, можно собрать простой recon pipeline:

```bash
scripts/pipeline_subfinder.sh example.com --ports 80,443,8080,8443
```

Pipeline делает следующее:

1. Собирает поддомены через `subfinder`.
2. Сохраняет список целей в `reports/`.
3. Передает список в Python-сканер.
4. Создает JSON и Markdown отчеты.
5. Создает target list для Nuclei.
6. Отправляет Telegram summary, если заданы `TELEGRAM_BOT_TOKEN` и `TELEGRAM_CHAT_ID`.

## Формат отчета

JSON-отчет содержит четыре основные секции:

- `open_ports` — найденные TCP-сервисы.
- `issues` — AppSec findings с severity, evidence и recommendation.
- `discovered_paths` — пути, найденные smart fuzzer.
- `errors` — нефатальные ошибки отдельных проверок.

Пример finding:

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

## Что я изучил в процессе

- Как работает TCP connect scanning и почему он удобен для инструмента без root-прав.
- Как проектировать CLI так, чтобы инструмент было удобно использовать вручную и в automation pipeline.
- Почему для web fuzzing нужен baseline-запрос, иначе кастомные 200-страницы дают много false positives.
- Как проверять CORS misconfiguration через controlled `Origin`.
- Почему evidence в отчетах должен быть полезным, но не должен размножать секреты.
- Как разделять scanner core, reporting и orchestration scripts.

## Мой личный вклад и улучшения

- Собрал модульную структуру вместо одного большого скрипта.
- Добавил safety controls: `--max-hosts`, timeout, `--fuzz-limit`, запуск web-проверок только по web-портам.
- Реализовал JSON/Markdown reporting и Nuclei target list.
- Добавил локальный уязвимый стенд для безопасной демонстрации проекта.
- Добавил bash-скрипты для практического сценария: recon -> scan -> report -> notification.
- Отделил machine-readable output от human-readable Markdown.

## Ограничения

- Это не замена Nmap, Nuclei, Burp Suite или полноценному DAST.
- Сканер не делает fingerprinting сервисов по banner grabbing.
- Smart fuzzer использует небольшой starter wordlist.
- JS secret detection основан на regex и может давать false positives.
- Web checks покрывают только базовые misconfiguration и не выполняют глубокую бизнес-логику.

## Планы по развитию

- Добавить banner grabbing и более точную идентификацию web-сервисов.
- Добавить HTML-отчет с фильтрами по severity.
- Добавить SARIF output для GitHub Security tab.
- Добавить опциональный запуск Nuclei по созданному target list.
- Добавить screenshots найденных web-сервисов через Playwright.
- Добавить Dockerfile и docker-compose для воспроизводимого demo.

## Проверка проекта

```bash
python3 -B -m unittest discover -s tests
PYTHONPYCACHEPREFIX=/tmp/appsec_pycache python3 -m compileall appsec_framework
```

## Лицензия и этика

Проект создан для обучения, портфолио и авторизованных проверок. Не используйте его для сканирования чужой инфраструктуры без разрешения.
