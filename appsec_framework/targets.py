"""Разбор целей и портов из CLI-аргументов.

В этом модуле собрана валидация входных данных. Это снижает риск случайно
запустить слишком широкий scan range и делает CLI-поведение предсказуемым.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Iterable, List, Optional


def parse_ports(port_spec: str) -> List[int]:
    """Разобрать строку портов вида `80,443,8000-8010`.

    Порты сортируются и дедуплицируются, чтобы downstream-модули не запускали
    одинаковые проверки несколько раз.
    """
    ports = set()
    for raw_part in port_spec.split(","):
        part = raw_part.strip()
        if not part:
            continue
        if "-" in part:
            start_raw, end_raw = part.split("-", 1)
            start = int(start_raw)
            end = int(end_raw)
            if start > end:
                raise ValueError(f"Invalid port range: {part}")
            for port in range(start, end + 1):
                _validate_port(port)
                ports.add(port)
        else:
            port = int(part)
            _validate_port(port)
            ports.add(port)
    if not ports:
        raise ValueError("No ports were provided")
    return sorted(ports)


def load_targets(
    target: Optional[str],
    targets_file: Optional[str],
    max_hosts: int,
) -> List[str]:
    """Загрузить цели из CLI-аргумента и/или файла.

    Поддержка обоих источников нужна для двух сценариев: ручной разовый запуск
    по одному домену и автоматизированный pipeline, где список целей приходит
    из внешнего инструмента вроде subfinder.
    """
    raw_targets: List[str] = []
    if target:
        raw_targets.append(target)
    if targets_file:
        path = Path(targets_file)
        for line in path.read_text(encoding="utf-8").splitlines():
            value = line.strip()
            if value and not value.startswith("#"):
                raw_targets.append(value)

    if not raw_targets:
        raise ValueError("Provide a target or --targets-file")

    expanded: List[str] = []
    for item in raw_targets:
        expanded.extend(_expand_target(item, max_hosts=max_hosts))

    return _dedupe(expanded)


def _expand_target(value: str, max_hosts: int) -> List[str]:
    """Раскрыть CIDR в список host-адресов с защитным лимитом."""
    if "/" not in value:
        return [value]

    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return [value]

    if network.num_addresses > max_hosts:
        raise ValueError(
            f"Target network {network} has {network.num_addresses} addresses. "
            f"Increase --max-hosts if this is intentional."
        )

    hosts = list(network.hosts())
    if not hosts and network.num_addresses == 1:
        hosts = [network.network_address]
    return [str(host) for host in hosts]


def _dedupe(values: Iterable[str]) -> List[str]:
    """Удалить дубликаты, сохранив порядок из входного списка."""
    seen = set()
    result = []
    for value in values:
        if value not in seen:
            result.append(value)
            seen.add(value)
    return result


def _validate_port(port: int) -> None:
    """Отдельная проверка упрощает тестирование диапазона TCP-портов."""
    if port < 1 or port > 65535:
        raise ValueError(f"Invalid port: {port}")
