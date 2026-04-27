"""TCP port scanning module."""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
from typing import Iterable, List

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
) -> List[PortFinding]:
    """Scan a list of targets and return open TCP ports."""
    findings: List[PortFinding] = []
    jobs = []

    with ThreadPoolExecutor(max_workers=threads) as executor:
        for target in targets:
            for port in ports:
                jobs.append(executor.submit(scan_port, target, port, timeout))

        for future in as_completed(jobs):
            finding = future.result()
            if finding:
                findings.append(finding)
                print(f"[+] {finding.target:30} tcp/{finding.port:<5} {finding.service}")

    return sorted(findings, key=lambda item: (item.target, item.port))


def scan_port(target: str, port: int, timeout: float) -> PortFinding:
    """Try to establish a TCP connection to a host:port."""
    try:
        with closing(socket.create_connection((target, port), timeout=timeout)):
            return PortFinding(target=target, port=port, service=service_name(port))
    except OSError:
        return None


def service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"
