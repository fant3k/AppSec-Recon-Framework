"""Веб-проверки, которые дополняют обычный port scan AppSec-контекстом.

Здесь собраны недорогие active checks: они не пытаются эксплуатировать
приложение глубоко, но помогают быстро найти типовые misconfiguration,
которые часто встречаются на реальных внешних периметрах.
"""

from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from .models import DiscoveredPath, Issue

try:
    import requests

    try:
        from urllib3.exceptions import InsecureRequestWarning

        # В разведке часто встречаются self-signed сертификаты. Warning
        # отключается только для читаемости вывода; пользователь может включить
        # строгую проверку сертификатов через --verify-tls.
        requests.packages.urllib3.disable_warnings(category=InsecureRequestWarning)
    except Exception:
        pass
except ImportError:
    requests = None


# Список используется только для диагностического сообщения: protocol probing
# выполняется на каждом открытом порту, включая нестандартные.
WEB_PORTS = {80, 81, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000}
TLS_FIRST_PORTS = {443, 4443, 8443, 9443}
MAX_RESPONSE_BYTES = 512 * 1024
MAX_JAVASCRIPT_BYTES = 200 * 1024

# Для sensitive paths одного HTTP 200 мало: некоторые приложения отдают
# кастомную страницу ошибки с кодом 200. Поэтому у каждого пути есть несколько
# сигнатур, которые повышают уверенность в finding.
SENSITIVE_PATHS: Dict[str, Tuple[str, str, Tuple[str, ...]]] = {
    "/.git/config": (
        "Exposed Git repository metadata",
        "high",
        ("[core]", "repositoryformatversion"),
    ),
    "/.env": (
        "Exposed environment file",
        "critical",
        ("APP_KEY=", "DB_PASSWORD", "SECRET", "TOKEN", "PASSWORD"),
    ),
    "/.vscode/sftp.json": (
        "Exposed editor deployment config",
        "high",
        ("password", "host", "username"),
    ),
    "/phpinfo.php": (
        "Exposed PHP info page",
        "medium",
        ("phpinfo()", "PHP Version", "Configuration"),
    ),
    "/server-status": (
        "Exposed Apache server-status",
        "medium",
        ("Apache Server Status", "Server Version"),
    ),
    "/backup.sql": (
        "Exposed database backup",
        "critical",
        ("CREATE TABLE", "INSERT INTO", "mysqldump"),
    ),
    "/swagger.json": (
        "Public Swagger/OpenAPI document",
        "low",
        ('"swagger"', '"openapi"', '"paths"'),
    ),
    "/actuator/env": (
        "Exposed Spring Actuator environment",
        "high",
        ('"propertySources"', '"activeProfiles"', "spring"),
    ),
}

SECRET_PATTERNS = {
    "client_side_secret": re.compile(
        r"(?i)\b(api[_-]?key|secret|token|password|passwd|authorization)\b"
        r"\s*[:=]\s*[\"']([A-Za-z0-9_\-./+=]{12,})[\"']"
    ),
    "aws_access_key_id": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
}


@dataclass
class WebScanOutput:
    """Результат проверки одного web-сервиса."""

    issues: List[Issue]
    discovered_paths: List[DiscoveredPath]
    errors: List[str]
    base_url: Optional[str] = None
    status_code: Optional[int] = None
    server: str = ""


class ScriptParser(HTMLParser):
    """Минимальный HTML-парсер для извлечения title и same-origin JS-файлов."""

    def __init__(self) -> None:
        super().__init__()
        self.scripts: List[str] = []
        self.title = ""
        self._inside_title = False

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag.lower() == "script":
            attrs_dict = dict(attrs)
            src = attrs_dict.get("src")
            if src:
                self.scripts.append(src)
        elif tag.lower() == "title":
            self._inside_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._inside_title = False

    def handle_data(self, data: str) -> None:
        if self._inside_title:
            self.title += data.strip()


class WebScanner:
    """Координатор web-проверок для одного HTTP/HTTPS сервиса."""

    def __init__(
        self,
        timeout: float,
        verify_tls: bool,
        fuzz_wordlist: Optional[str],
        fuzz_limit: int,
        skip_fuzz: bool,
        request_delay: float = 0.05,
    ) -> None:
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.fuzz_wordlist = fuzz_wordlist
        self.fuzz_limit = fuzz_limit
        self.skip_fuzz = skip_fuzz
        self.request_delay = request_delay
        self._request_count = 0
        self.session = requests.Session() if requests else None
        if self.session:
            self.session.headers.update(
                {"User-Agent": "AppSec-Recon-Framework/1.0 authorized-security-scan"}
            )

    @property
    def available(self) -> bool:
        """Проверить, доступна ли зависимость requests."""
        return requests is not None

    def scan_service(self, target: str, port: int) -> WebScanOutput:
        """Запустить все web-модули для найденного порта.

        Сначала запрашивается главная страница. Она нужна сразу для нескольких
        проверок: security headers, базовая доступность и сбор JS-файлов.
        """
        if not self.available:
            return WebScanOutput(
                issues=[],
                discovered_paths=[],
                errors=["Python package 'requests' is not installed. Run: pip install -r requirements.txt"],
            )

        issues: List[Issue] = []
        discovered_paths: List[DiscoveredPath] = []
        errors: List[str] = []

        base_url, homepage = self._probe_http_service(target, port)
        if not base_url or homepage is None:
            errors = [f"{target}:{port}: HTTP(S) probe failed"] if is_web_port(port) else []
            return WebScanOutput([], [], errors)

        if homepage.status_code >= 500:
            return WebScanOutput(
                [],
                [],
                [f"{base_url}: HTTP {homepage.status_code} on homepage"],
                base_url=base_url,
                status_code=homepage.status_code,
                server=homepage.headers.get("Server", ""),
            )

        issues.extend(self._check_security_headers(target, base_url, homepage))
        issues.extend(self._check_cors(target, base_url))
        issues.extend(self._check_sensitive_paths(target, base_url))
        issues.extend(self._check_javascript_secrets(target, base_url, homepage.text))

        if not self.skip_fuzz and self.fuzz_wordlist:
            discovered_paths.extend(self._fuzz_paths(target, base_url))

        return WebScanOutput(
            issues,
            discovered_paths,
            errors,
            base_url=base_url,
            status_code=homepage.status_code,
            server=homepage.headers.get("Server", ""),
        )

    def _probe_http_service(self, target: str, port: int):
        """Определить HTTP(S) по протоколу, а не только по номеру порта."""
        for base_url in candidate_base_urls(target, port):
            try:
                # Redirects не следуем автоматически: Location может вывести
                # scanner за подтвержденный scope на другой origin.
                response = self._get(base_url + "/", allow_redirects=False)
            except requests.RequestException:
                continue
            return base_url, response
        return None, None

    def _check_security_headers(self, target: str, base_url: str, response) -> List[Issue]:
        """Проверить защитные HTTP-заголовки на базовом уровне.

        Отсутствие заголовка не всегда является уязвимостью само по себе, но
        это хороший сигнал для первичного hardening review.
        """
        headers = response.headers
        issues: List[Issue] = []
        parsed = urlparse(base_url)

        if parsed.scheme == "https" and not headers.get("Strict-Transport-Security"):
            issues.append(
                Issue(
                    id="missing_hsts",
                    title="Missing HSTS header",
                    severity="low",
                    target=target,
                    url=base_url,
                    evidence="Strict-Transport-Security header is absent on an HTTPS service.",
                    recommendation="Enable HSTS after confirming the service is HTTPS-only.",
                )
            )

        if not headers.get("Content-Security-Policy"):
            issues.append(
                Issue(
                    id="missing_csp",
                    title="Missing Content-Security-Policy",
                    severity="low",
                    target=target,
                    url=base_url,
                    evidence="Content-Security-Policy header is absent.",
                    recommendation="Define a CSP that fits the application and blocks unsafe script sources.",
                )
            )

        has_frame_ancestors = "frame-ancestors" in headers.get("Content-Security-Policy", "").lower()
        if not headers.get("X-Frame-Options") and not has_frame_ancestors:
            issues.append(
                Issue(
                    id="missing_clickjacking_protection",
                    title="Missing clickjacking protection",
                    severity="low",
                    target=target,
                    url=base_url,
                    evidence="Neither X-Frame-Options nor CSP frame-ancestors is present.",
                    recommendation="Use CSP frame-ancestors or X-Frame-Options to control framing.",
                )
            )

        if headers.get("X-Content-Type-Options", "").lower() != "nosniff":
            issues.append(
                Issue(
                    id="missing_nosniff",
                    title="Missing X-Content-Type-Options: nosniff",
                    severity="low",
                    target=target,
                    url=base_url,
                    evidence="X-Content-Type-Options is absent or not set to nosniff.",
                    recommendation="Set X-Content-Type-Options: nosniff on application responses.",
                )
            )

        return issues

    def _check_cors(self, target: str, base_url: str) -> List[Issue]:
        """Проверить отражение недоверенного Origin в CORS-заголовках."""
        origin = "https://evil.example"
        try:
            response = self._get(base_url + "/", headers={"Origin": origin}, allow_redirects=False)
        except requests.RequestException:
            return []

        acao = response.headers.get("Access-Control-Allow-Origin", "")
        acac = response.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
        if not acao:
            return []

        if acao == "*" or acao == origin:
            severity = "high" if acac and acao == origin else "medium"
            return [
                Issue(
                    id="cors_misconfiguration",
                    title="Permissive CORS policy",
                    severity=severity,
                    target=target,
                    url=base_url,
                    evidence=(
                        f"Origin {origin} received Access-Control-Allow-Origin: {acao}; "
                        f"credentials={acac}."
                    ),
                    recommendation=(
                        "Restrict CORS to trusted origins and avoid reflecting arbitrary Origin values."
                    ),
                    metadata={"acao": acao, "credentials": acac},
                )
            ]
        return []

    def _check_sensitive_paths(self, target: str, base_url: str) -> List[Issue]:
        """Проверить публикацию файлов и endpoints, которые часто забывают закрыть."""
        issues: List[Issue] = []
        for path, (title, severity, signatures) in SENSITIVE_PATHS.items():
            try:
                response = self._get(
                    base_url + path,
                    headers={"Range": "bytes=0-8191"},
                    allow_redirects=False,
                )
            except requests.RequestException:
                continue

            if response.status_code != 200:
                continue

            body = response.text[:8192]
            signature_hit = any(signature.lower() in body.lower() for signature in signatures)
            if not signature_hit:
                # HTTP 200 без ожидаемой сигнатуры считается soft-404 или
                # страницей логина, а не подтвержденной утечкой.
                continue

            issues.append(
                Issue(
                    id="exposed_sensitive_path",
                    title=title,
                    severity=severity,
                    target=target,
                    url=base_url + path,
                    evidence=(
                        f"HTTP 200, length={len(response.content)}, "
                        f"signature_match={signature_hit}."
                    ),
                    recommendation="Remove the file from the web root or restrict access at the server layer.",
                    metadata={"path": path, "signature_match": signature_hit},
                )
            )
        return issues

    def _check_javascript_secrets(self, target: str, base_url: str, homepage_html: str) -> List[Issue]:
        """Найти секретоподобные значения в HTML и same-origin JavaScript.

        Значения в evidence намеренно редактируются: отчет должен помогать
        расследованию, но не размножать секреты по логам и артефактам CI.
        """
        parser = ScriptParser()
        parser.feed(homepage_html or "")
        script_urls = [urljoin(base_url + "/", src) for src in parser.scripts]

        same_origin_scripts = []
        base_origin = _origin(base_url)
        for script_url in script_urls:
            if _origin(script_url) == base_origin:
                same_origin_scripts.append(script_url)

        issues: List[Issue] = []
        candidates = [(base_url + "/", homepage_html)] + [
            (url, self._safe_get_text(url)) for url in same_origin_scripts[:10]
        ]
        for url, body in candidates:
            if not body:
                continue
            for pattern_name, pattern in SECRET_PATTERNS.items():
                match = pattern.search(body)
                if not match:
                    continue
                evidence = _redacted_secret_evidence(pattern_name, match)
                issues.append(
                    Issue(
                        id="potential_js_secret",
                        title="Potential secret in client-side JavaScript",
                        severity="high",
                        target=target,
                        url=url,
                        evidence=evidence,
                        recommendation=(
                            "Move secrets server-side, rotate exposed credentials, and use short-lived tokens."
                        ),
                        metadata={"pattern": pattern_name},
                    )
                )
                break
        return issues

    def _fuzz_paths(self, target: str, base_url: str) -> List[DiscoveredPath]:
        """Перебрать словарь путей и отфильтровать вероятные false positives."""
        wordlist = load_wordlist(self.fuzz_wordlist, limit=self.fuzz_limit)
        if not wordlist:
            return []

        baseline_path = f"/__appsec_probe_{uuid.uuid4().hex}"
        baseline = None
        try:
            # Baseline-запрос помогает отсеять приложения, которые возвращают
            # одинаковую страницу "не найдено" с кодом 200 на любой путь.
            baseline = self._get(base_url + baseline_path, allow_redirects=False)
        except requests.RequestException:
            pass

        discovered: List[DiscoveredPath] = []
        for word in wordlist:
            path = "/" + word.strip().lstrip("/")
            if not path or path == "/":
                continue
            url = base_url + path
            try:
                response = self._get(url, allow_redirects=False)
            except requests.RequestException:
                continue

            if not _interesting_fuzz_response(response, baseline):
                continue

            title = _extract_title(response.text)
            discovered.append(
                DiscoveredPath(
                    target=target,
                    url=url,
                    status_code=response.status_code,
                    content_length=len(response.content),
                    title=title,
                    source="smart_fuzzer",
                )
            )
            print(f"[web] discovered {response.status_code} {url}")
        return discovered

    def _safe_get_text(self, url: str) -> str:
        """Скачать JS-файл с ограничением размера и без падения всего скана."""
        try:
            response = self._get(
                url,
                headers={"Range": f"bytes=0-{MAX_JAVASCRIPT_BYTES - 1}"},
                allow_redirects=False,
                max_bytes=MAX_JAVASCRIPT_BYTES,
            )
            if response.status_code >= 300:
                return ""
            content_type = response.headers.get("Content-Type", "")
            if "javascript" not in content_type and not url.lower().endswith(".js"):
                return ""
            return response.text[:MAX_JAVASCRIPT_BYTES]
        except requests.RequestException:
            return ""

    def _get(self, url: str, max_bytes: int = MAX_RESPONSE_BYTES, **kwargs):
        """Выполнить bounded GET с общей задержкой и лимитом ответа."""
        if self._request_count and self.request_delay:
            time.sleep(self.request_delay)
        self._request_count += 1
        response = self.session.get(
            url,
            timeout=self.timeout,
            verify=self.verify_tls,
            headers=kwargs.pop("headers", None),
            stream=True,
            **kwargs,
        )
        declared_length = response.headers.get("Content-Length")
        if declared_length:
            try:
                too_large = int(declared_length) > max_bytes
            except ValueError:
                too_large = False
            if too_large:
                response.close()
                raise requests.RequestException(
                    f"Response exceeds {max_bytes} byte safety limit"
                )
        chunks = []
        received = 0
        for chunk in response.iter_content(chunk_size=16 * 1024):
            received += len(chunk)
            if received > max_bytes:
                response.close()
                raise requests.RequestException(
                    f"Response exceeds {max_bytes} byte safety limit"
                )
            chunks.append(chunk)
        response._content = b"".join(chunks)
        response._content_consumed = True
        return response


def is_web_port(port: int) -> bool:
    """Определить, стоит ли запускать HTTP-проверки для найденного порта."""
    return port in WEB_PORTS


def build_base_url(target: str, port: int) -> str:
    """Собрать базовый URL с учетом схемы, IPv6 и стандартных портов."""
    scheme = "https" if port in {443, 8443} else "http"
    host = f"[{target}]" if ":" in target and not target.startswith("[") else target
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    return f"{scheme}://{host}" if default_port else f"{scheme}://{host}:{port}"


def candidate_base_urls(target: str, port: int) -> List[str]:
    """Вернуть HTTP/HTTPS кандидаты с наиболее вероятной схемой первой."""
    host = f"[{target}]" if ":" in target and not target.startswith("[") else target
    schemes = ("https", "http") if port in TLS_FIRST_PORTS else ("http", "https")
    urls = []
    for scheme in schemes:
        default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        urls.append(f"{scheme}://{host}" if default_port else f"{scheme}://{host}:{port}")
    return urls


def load_wordlist(path: Optional[str], limit: int) -> List[str]:
    """Загрузить wordlist с поддержкой комментариев и лимита на размер."""
    if not path:
        return []
    wordlist_path = Path(path)
    if not wordlist_path.exists():
        return []
    words = []
    for line in wordlist_path.read_text(encoding="utf-8").splitlines():
        value = line.strip()
        if value and not value.startswith("#"):
            words.append(value)
        if limit and len(words) >= limit:
            break
    return words


def _interesting_fuzz_response(response, baseline) -> bool:
    """Решить, похож ли ответ fuzzing-запроса на существующий ресурс."""
    if response.status_code not in {200, 204, 301, 302, 307, 308, 401, 403}:
        return False
    if baseline is None:
        return True
    if response.status_code != baseline.status_code:
        return True
    return abs(len(response.content) - len(baseline.content)) > 80


def _extract_title(html: str) -> str:
    """Извлечь title для удобства ручного анализа найденных страниц."""
    parser = ScriptParser()
    parser.feed(html or "")
    return " ".join(parser.title.split())[:120]


def _origin(url: str) -> str:
    """Вернуть origin в формате scheme://host[:port]."""
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _redacted_secret_evidence(pattern_name: str, match) -> str:
    """Сформировать evidence без вывода полного секрета в отчет."""
    if pattern_name == "client_side_secret" and len(match.groups()) >= 2:
        key_name = match.group(1)
        value = match.group(2)
        return f"{key_name}=<redacted length={len(value)}>"
    if pattern_name == "aws_access_key_id":
        value = match.group(0)
        return f"AWS access key id pattern detected: {value[:4]}...{value[-4:]}"
    return "Secret-like pattern detected; value redacted."
