"""Формирование отчетов для человека и для автоматизации."""

from __future__ import annotations

import json
from pathlib import Path

from .models import ScanResult
from .web import build_base_url, is_web_port


SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def write_json_report(result: ScanResult, output_path: str) -> None:
    """Сохранить полный результат сканирования в machine-readable формате."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(result.to_dict(), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def write_markdown_report(result: ScanResult, output_path: str) -> None:
    """Сохранить компактный Markdown-отчет для ручного просмотра."""
    output_file = Path(output_path)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    lines = [
        "# AppSec Scan Report",
        "",
        f"- Started: `{result.started_at}`",
        f"- Finished: `{result.finished_at}`",
        f"- Open ports: `{len(result.open_ports)}`",
        f"- Issues: `{len(result.issues)}`",
        f"- Discovered paths: `{len(result.discovered_paths)}`",
        "",
        "## Issues",
        "",
    ]

    if not result.issues:
        lines.append("No issues were found.")
    else:
        for issue in sorted(result.issues, key=lambda item: _severity_rank(item.severity)):
            lines.extend(
                [
                    f"### [{issue.severity.upper()}] {issue.title}",
                    "",
                    f"- Target: `{issue.target}`",
                    f"- URL: `{issue.url}`",
                    f"- Evidence: {issue.evidence}",
                    f"- Recommendation: {issue.recommendation}",
                    "",
                ]
            )

    lines.extend(["", "## Open Ports", ""])
    if not result.open_ports:
        lines.append("No open ports were found.")
    else:
        for finding in result.open_ports:
            lines.append(f"- `{finding.target}:{finding.port}` {finding.service}")

    lines.extend(["", "## Discovered Paths", ""])
    if not result.discovered_paths:
        lines.append("No paths were discovered by the fuzzer.")
    else:
        for discovered in result.discovered_paths:
            suffix = f" - {discovered.title}" if discovered.title else ""
            lines.append(
                f"- `{discovered.status_code}` `{discovered.url}` "
                f"length={discovered.content_length}{suffix}"
            )

    output_file.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_nuclei_targets(result: ScanResult, output_path: str) -> None:
    """Сформировать список URL, который можно передать в Nuclei.

    Сам запуск Nuclei оставлен вне Python-кода осознанно: так инструмент не
    тянет внешнюю зависимость и может использоваться даже там, где Nuclei не
    установлен.
    """
    urls = []
    seen = set()
    for finding in result.open_ports:
        if not is_web_port(finding.port):
            continue
        url = build_base_url(finding.target, finding.port)
        if url not in seen:
            urls.append(url)
            seen.add(url)

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(urls) + ("\n" if urls else ""), encoding="utf-8")


def print_summary(result: ScanResult, json_path: str) -> None:
    """Вывести короткую сводку, чтобы результат был понятен без открытия JSON."""
    print("\n[*] Scan summary")
    print(f"    Open ports:       {len(result.open_ports)}")
    print(f"    Issues:           {len(result.issues)}")
    print(f"    Discovered paths: {len(result.discovered_paths)}")

    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for issue in result.issues:
        counts[issue.severity] = counts.get(issue.severity, 0) + 1
    severity_line = ", ".join(f"{name}={count}" for name, count in counts.items() if count)
    if severity_line:
        print(f"    Severity:         {severity_line}")

    print(f"    JSON report:      {json_path}")


def _severity_rank(severity: str) -> int:
    try:
        return SEVERITY_ORDER.index(severity)
    except ValueError:
        return len(SEVERITY_ORDER)
