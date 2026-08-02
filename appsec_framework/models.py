"""Структуры данных, которые проходят через весь pipeline сканирования.

Dataclass-модели здесь намеренно простые: их легко сериализовать в JSON,
использовать в тестах и расширять новыми полями без жесткой привязки к
конкретному формату отчета.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def utc_now() -> str:
    """Вернуть UTC timestamp в формате, удобном для JSON-отчетов."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class PortFinding:
    """Открытый TCP-порт, найденный сетевым модулем."""

    target: str
    port: int
    service: str = "unknown"
    protocol: str = "tcp"


@dataclass
class WebService:
    """Подтвержденный HTTP(S)-сервис на открытом TCP-порту."""

    target: str
    port: int
    base_url: str
    status_code: int
    server: str = ""


@dataclass
class DiscoveredPath:
    """Веб-путь, который выглядит существующим по результатам fuzzing."""

    target: str
    url: str
    status_code: int
    content_length: int
    title: str = ""
    source: str = "fuzzer"


@dataclass
class Issue:
    """Security finding с evidence и рекомендацией по исправлению."""

    id: str
    title: str
    severity: str
    target: str
    url: str
    evidence: str
    recommendation: str
    confidence: str = "confirmed"
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanResult:
    """Итоговый объект одного запуска сканера."""

    scanner: str
    started_at: str
    finished_at: Optional[str]
    options: Dict[str, Any]
    open_ports: List[PortFinding] = field(default_factory=list)
    web_services: List[WebService] = field(default_factory=list)
    issues: List[Issue] = field(default_factory=list)
    discovered_paths: List[DiscoveredPath] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def finish(self) -> None:
        """Зафиксировать время окончания после завершения всех модулей."""
        self.finished_at = utc_now()

    def to_dict(self) -> Dict[str, Any]:
        """Преобразовать dataclass-дерево в обычный словарь для JSON."""
        return asdict(self)
