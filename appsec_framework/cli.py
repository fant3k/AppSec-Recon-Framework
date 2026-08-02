"""CLI-слой проекта.

Вся логика запуска сведена сюда: аргументы командной строки, создание объекта
результата, последовательный запуск сетевых и web-модулей, запись отчетов.
"""

from __future__ import annotations

import argparse
import ipaddress
from datetime import datetime, timezone
from importlib.resources import files

from . import __version__
from .models import ScanResult, utc_now
from .network import DEFAULT_PORTS, scan_targets
from .reporting import (
    print_summary,
    write_json_report,
    write_markdown_report,
    write_nuclei_targets,
)
from .targets import load_targets, parse_ports
from .models import WebService
from .web import WebScanner


DEFAULT_WORDLIST = str(files("appsec_framework").joinpath("data/common-web.txt"))


def build_parser() -> argparse.ArgumentParser:
    """Собрать argparse parser.

    Значения по умолчанию выбраны консервативно: небольшой timeout, лимит на
    CIDR и ограничение fuzzing-словаря защищают от случайно слишком шумного
    запуска.
    """
    parser = argparse.ArgumentParser(
        description="AppSec Recon Framework: TCP scanner + web misconfiguration checks + smart fuzzer",
    )
    parser.add_argument("target", nargs="?", help="IP, domain, or CIDR, e.g. 192.168.1.0/24")
    parser.add_argument("--targets-file", help="File with one target per line")
    parser.add_argument("--ports", default=DEFAULT_PORTS, help=f"Ports or ranges. Default: {DEFAULT_PORTS}")
    parser.add_argument("--threads", type=int, default=100, help="TCP scanner worker threads")
    parser.add_argument("--timeout", type=float, default=0.8, help="Network timeout in seconds")
    parser.add_argument("--max-hosts", type=int, default=256, help="Safety limit for CIDR expansion")
    parser.add_argument(
        "--max-scan-jobs",
        type=int,
        default=100_000,
        help="Maximum target × port combinations for one run",
    )
    parser.add_argument("--web", action=argparse.BooleanOptionalAction, default=True, help="Run web AppSec modules")
    parser.add_argument("--skip-fuzz", action="store_true", help="Disable Smart Fuzzer module")
    parser.add_argument("--fuzz-wordlist", default=DEFAULT_WORDLIST, help="Path to web content wordlist")
    parser.add_argument("--fuzz-limit", type=int, default=200, help="Maximum wordlist entries per web service")
    parser.add_argument(
        "--request-delay",
        type=float,
        default=0.05,
        help="Delay between active web requests in seconds",
    )
    parser.add_argument("--verify-tls", action="store_true", help="Verify TLS certificates during web checks")
    parser.add_argument("--json-out", help="Path to JSON report")
    parser.add_argument("--markdown-out", help="Optional Markdown report path")
    parser.add_argument("--nuclei-targets", help="Write discovered web URLs as a Nuclei target list")
    parser.add_argument(
        "--acknowledge-authorization",
        action="store_true",
        help="Confirm explicit permission for every non-loopback target",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv=None) -> int:
    """Выполнить полный цикл сканирования и вернуть process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    print("[!] Only scan systems you own or have explicit permission to test.")

    try:
        targets = load_targets(args.target, args.targets_file, max_hosts=args.max_hosts)
        ports = parse_ports(args.ports)
        validate_runtime_options(args, targets, ports)
    except ValueError as exc:
        parser.error(str(exc))

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    json_out = args.json_out or f"reports/scan_{timestamp}.json"

    result = ScanResult(
        scanner=f"appsec-recon-framework/{__version__}",
        started_at=utc_now(),
        finished_at=None,
        options={
            "targets": targets,
            "ports": ports,
            "threads": args.threads,
            "timeout": args.timeout,
            "max_scan_jobs": args.max_scan_jobs,
            "web": args.web,
            "skip_fuzz": args.skip_fuzz,
            "fuzz_wordlist": args.fuzz_wordlist,
            "fuzz_limit": args.fuzz_limit,
            "request_delay": args.request_delay,
            "verify_tls": args.verify_tls,
        },
    )

    print(f"[*] Targets: {len(targets)}")
    print(f"[*] Ports:   {len(ports)}")
    print("[*] Starting TCP scan...\n")

    result.open_ports = scan_targets(targets, ports, timeout=args.timeout, threads=args.threads)

    if args.web:
        if result.open_ports:
            print(f"\n[*] Probing {len(result.open_ports)} open port(s) for HTTP(S)...")
        scanner = WebScanner(
            timeout=args.timeout,
            verify_tls=args.verify_tls,
            fuzz_wordlist=args.fuzz_wordlist,
            fuzz_limit=args.fuzz_limit,
            skip_fuzz=args.skip_fuzz,
            request_delay=args.request_delay,
        )
        for finding in result.open_ports:
            output = scanner.scan_service(finding.target, finding.port)
            if output.base_url:
                result.web_services.append(
                    WebService(
                        target=finding.target,
                        port=finding.port,
                        base_url=output.base_url,
                        status_code=output.status_code or 0,
                        server=output.server,
                    )
                )
            result.issues.extend(output.issues)
            result.discovered_paths.extend(output.discovered_paths)
            result.errors.extend(output.errors)
            for issue in output.issues:
                print(f"[{issue.severity.upper()}] {issue.title}: {issue.url}")

    result.finish()
    write_json_report(result, json_out)

    if args.markdown_out:
        write_markdown_report(result, args.markdown_out)
        print(f"    Markdown report:  {args.markdown_out}")

    if args.nuclei_targets:
        write_nuclei_targets(result, args.nuclei_targets)
        print(f"    Nuclei targets:   {args.nuclei_targets}")

    if result.errors:
        print("\n[*] Non-fatal errors")
        for error in result.errors[:10]:
            print(f"    - {error}")
        if len(result.errors) > 10:
            print(f"    - ...and {len(result.errors) - 10} more")

    print_summary(result, json_out)
    return 0


def validate_runtime_options(args, targets, ports) -> None:
    """Проверить ресурсные лимиты и явное подтверждение авторизации."""
    if not 1 <= args.threads <= 512:
        raise ValueError("--threads must be between 1 and 512")
    if not 0.05 <= args.timeout <= 60:
        raise ValueError("--timeout must be between 0.05 and 60 seconds")
    if not 1 <= args.max_hosts <= 65_536:
        raise ValueError("--max-hosts must be between 1 and 65536")
    if not 1 <= args.max_scan_jobs <= 1_000_000:
        raise ValueError("--max-scan-jobs must be between 1 and 1000000")
    if not 0 <= args.fuzz_limit <= 5_000:
        raise ValueError("--fuzz-limit must be between 0 and 5000")
    if not 0 <= args.request_delay <= 10:
        raise ValueError("--request-delay must be between 0 and 10 seconds")

    scan_jobs = len(targets) * len(ports)
    if scan_jobs > args.max_scan_jobs:
        raise ValueError(
            f"Scan would create {scan_jobs} jobs; --max-scan-jobs is {args.max_scan_jobs}"
        )
    if any(not _is_loopback_target(target) for target in targets):
        if not args.acknowledge_authorization:
            raise ValueError(
                "Non-loopback targets require --acknowledge-authorization"
            )


def _is_loopback_target(target: str) -> bool:
    if target.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(target).is_loopback
    except ValueError:
        return False


if __name__ == "__main__":
    raise SystemExit(main())
