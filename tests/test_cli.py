import unittest

from appsec_framework.cli import build_parser, validate_runtime_options
from appsec_framework.targets import load_targets, parse_ports


class CliSafetyTests(unittest.TestCase):
    def args(self, *extra):
        return build_parser().parse_args(["127.0.0.1", *extra])

    def test_loopback_demo_does_not_require_authorization_flag(self):
        args = self.args("--ports", "8088")
        validate_runtime_options(args, ["127.0.0.1"], [8088])

    def test_external_target_requires_explicit_authorization(self):
        args = self.args("--ports", "443")
        with self.assertRaisesRegex(ValueError, "acknowledge-authorization"):
            validate_runtime_options(args, ["example.com"], [443])

    def test_invalid_resource_limits_are_rejected(self):
        for option, value in [
            ("--threads", "0"),
            ("--timeout", "0"),
            ("--fuzz-limit", "5001"),
            ("--request-delay", "-1"),
        ]:
            with self.subTest(option=option):
                args = self.args(option, value)
                with self.assertRaises(ValueError):
                    validate_runtime_options(args, ["127.0.0.1"], [80])

    def test_scan_job_limit_is_enforced(self):
        args = self.args("--max-scan-jobs", "2")
        with self.assertRaisesRegex(ValueError, "would create"):
            validate_runtime_options(args, ["127.0.0.1"], [80, 81, 82])


if __name__ == "__main__":
    unittest.main()
