"""Shared result models for the scanner."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class PortFinding:
    target: str
    port: int
    service: str = "unknown"
    protocol: str = "tcp"


@dataclass
class DiscoveredPath:
    target: str
    url: str
    status_code: int
    content_length: int
    title: str = ""
    source: str = "fuzzer"


@dataclass
class Issue:
    id: str
    title: str
    severity: str
    target: str
    url: str
    evidence: str
    recommendation: str
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanResult:
    scanner: str
    started_at: str
    finished_at: Optional[str]
    options: Dict[str, Any]
    open_ports: List[PortFinding] = field(default_factory=list)
    issues: List[Issue] = field(default_factory=list)
    discovered_paths: List[DiscoveredPath] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def finish(self) -> None:
        self.finished_at = utc_now()

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
