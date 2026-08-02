"""TCP connect scanner.

Модуль использует обычное TCP-подключение вместо raw sockets. Это менее
гибко, чем SYN-scan, зато не требует root-прав и стабильно работает на
Linux/macOS в учебных и CI-сценариях.
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
from itertools import islice, product
from typing import Iterable, List, Optional

from .models import PortFinding


DEFAULT_PORTS = (
    "21,22,23,25,53,80,110,135,139,443,445,3306,3389,"
    "5000,5432,6379,8000,8080,8443,9200"
)


def scan_targets(
    targets: Iterable[str],
    ports: Iterable[int],
    timeout: float,
    threads: int,
    batch_multiplier: int = 4,
) -> List[PortFinding]:
    """Просканировать набор целей и вернуть только открытые TCP-порты.

    Потоки используются здесь не ради "ускорения любой ценой", а потому что
    connect-scan в основном ждет сеть. Для портфолио-проекта это простой и
    понятный способ показать базовую параллелизацию I/O-bound задач.
    """
    findings: List[PortFinding] = []
    with ThreadPoolExecutor(max_workers=threads) as executor:
        work = product(targets, ports)
        batch_size = max(threads, threads * batch_multiplier)
        while True:
            batch = list(islice(work, batch_size))
            if not batch:
                break
            jobs = [
                executor.submit(scan_port, target, port, timeout)
                for target, port in batch
            ]
            for future in as_completed(jobs):
                finding = future.result()
                if finding:
                    findings.append(finding)
                    print(f"[+] {finding.target:30} tcp/{finding.port:<5} {finding.service}")

    return sorted(findings, key=lambda item: (item.target, item.port))


def scan_port(target: str, port: int, timeout: float) -> Optional[PortFinding]:
    """Попробовать TCP connect к `target:port`.

    `None` означает закрытый/недоступный порт. Исключения не пробрасываются
    выше, чтобы один нестабильный host не ломал весь запуск.
    """
    try:
        with closing(socket.create_connection((target, port), timeout=timeout)):
            return PortFinding(target=target, port=port, service=service_name(port))
    except OSError:
        return None


def service_name(port: int) -> str:
    """Получить стандартное имя сервиса из локальной системной базы."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"
