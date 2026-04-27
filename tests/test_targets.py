import unittest

from appsec_framework.targets import load_targets, parse_ports


class TargetParsingTests(unittest.TestCase):
    """Проверки парсинга входных данных CLI.

    Эти тесты закрывают не security findings, а safety controls: корректный
    разбор портов и защиту от случайного запуска по слишком большой сети.
    """

    def test_parse_ports_supports_ranges(self):
        self.assertEqual(parse_ports("80,443,8000-8002"), [80, 443, 8000, 8001, 8002])

    def test_load_targets_expands_small_cidr(self):
        self.assertEqual(load_targets("192.0.2.0/30", None, max_hosts=8), ["192.0.2.1", "192.0.2.2"])

    def test_load_targets_rejects_large_cidr_by_default(self):
        with self.assertRaises(ValueError):
            load_targets("10.0.0.0/8", None, max_hosts=256)


if __name__ == "__main__":
    unittest.main()
