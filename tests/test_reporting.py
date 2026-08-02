import json
import tempfile
import unittest
from pathlib import Path

from appsec_framework.models import Issue, PortFinding, ScanResult, WebService
from appsec_framework.reporting import (
    write_json_report,
    write_markdown_report,
    write_nuclei_targets,
)


class ReportingTests(unittest.TestCase):
    def result(self):
        return ScanResult(
            scanner="test/1",
            started_at="2026-01-01T00:00:00+00:00",
            finished_at="2026-01-01T00:00:01+00:00",
            options={"targets": ["127.0.0.1"]},
            open_ports=[PortFinding("127.0.0.1", 7000)],
            web_services=[WebService("127.0.0.1", 7000, "http://127.0.0.1:7000", 200)],
            issues=[
                Issue(
                    id="demo",
                    title="Demo finding",
                    severity="high",
                    target="127.0.0.1",
                    url="http://127.0.0.1:7000",
                    evidence="safe evidence",
                    recommendation="Fix it",
                )
            ],
        )

    def test_all_report_formats_are_consistent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            json_path = root / "scan.json"
            markdown_path = root / "scan.md"
            nuclei_path = root / "targets.txt"
            result = self.result()

            write_json_report(result, str(json_path))
            write_markdown_report(result, str(markdown_path))
            write_nuclei_targets(result, str(nuclei_path))

            payload = json.loads(json_path.read_text())
            self.assertEqual(payload["web_services"][0]["port"], 7000)
            self.assertIn("Demo finding", markdown_path.read_text())
            self.assertEqual(nuclei_path.read_text(), "http://127.0.0.1:7000\n")


if __name__ == "__main__":
    unittest.main()
