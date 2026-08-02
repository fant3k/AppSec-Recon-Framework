import socket
import threading
import unittest

from appsec_framework.network import scan_targets


class NetworkScannerTests(unittest.TestCase):
    def test_scan_targets_finds_local_listener(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]

        def accept_once():
            connection, _ = listener.accept()
            connection.close()
            listener.close()

        thread = threading.Thread(target=accept_once, daemon=True)
        thread.start()
        findings = scan_targets(["127.0.0.1"], [port], timeout=0.5, threads=2)
        thread.join(timeout=1)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].port, port)

    def test_scan_targets_accepts_a_large_iterable_without_global_job_queue(self):
        findings = scan_targets(
            ["127.0.0.1"],
            range(1, 20),
            timeout=0.01,
            threads=2,
            batch_multiplier=1,
        )
        self.assertIsInstance(findings, list)


if __name__ == "__main__":
    unittest.main()
