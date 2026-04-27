"""Target and port parsing helpers."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Iterable, List, Optional


def parse_ports(port_spec: str) -> List[int]:
    """Parse a comma-separated port list with optional ranges."""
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
    """Load targets from a positional argument, a file, or both."""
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
    seen = set()
    result = []
    for value in values:
        if value not in seen:
            result.append(value)
            seen.add(value)
    return result


def _validate_port(port: int) -> None:
    if port < 1 or port > 65535:
        raise ValueError(f"Invalid port: {port}")
