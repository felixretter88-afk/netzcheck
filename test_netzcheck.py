import json
import socket
import tempfile
import unittest
from pathlib import Path

import netzcheck


class ParseTests(unittest.TestCase):
    def test_ports(self):
        self.assertEqual(netzcheck.parse_ports("80,22,8000-8002,80"), [22, 80, 8000, 8001, 8002])

    def test_invalid_ports(self):
        for text in ("0", "65536", "90-80", "abc", "", "80-"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                netzcheck.parse_ports(text)

    def test_targets(self):
        self.assertEqual(netzcheck.parse_target("127.0.0.1"), ["127.0.0.1"])
        self.assertEqual(len(netzcheck.parse_target("192.168.0.0/24")), 254)

    def test_rejected_targets(self):
        for text in ("8.8.8.8", "10.0.0.0/8", "0.0.0.0/0", "quatsch"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                netzcheck.parse_target(text)


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]

    def tearDown(self):
        self.server.close()

    def test_finds_open_port(self):
        results = netzcheck.scan(["127.0.0.1"], [self.port])
        self.assertEqual([r["port"] for r in results], [self.port])

    def test_ignores_closed_port(self):
        self.server.close()
        self.assertEqual(netzcheck.scan(["127.0.0.1"], [self.port]), [])

    def test_writes_reports(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("report.json", "report.html"):
                path = Path(folder) / name
                code = netzcheck.main(["127.0.0.1", "-p", str(self.port), "-o", str(path)])
                self.assertEqual(code, 0)
                self.assertIn(str(self.port), path.read_text(encoding="utf-8"))
            data = json.loads((Path(folder) / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(data["results"][0]["port"], self.port)


class ReportTests(unittest.TestCase):
    def test_escapes_html(self):
        page = netzcheck.render_html([], "<script>", "heute")
        self.assertNotIn("<script>", page)


if __name__ == "__main__":
    unittest.main()
