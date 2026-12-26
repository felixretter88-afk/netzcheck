import contextlib
import io
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import netzcheck


class FakeServer:
    """Kleiner Server, der jede Verbindung mit einem festen Text begrüßt."""

    def __init__(self, banner=b""):
        self.banner = banner
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while True:
            try:
                conn, _ = self.socket.accept()
            except OSError:
                return
            with conn, contextlib.suppress(OSError):
                conn.sendall(self.banner)

    def close(self):
        # shutdown weckt accept() auf, close allein reicht unter Linux nicht
        with contextlib.suppress(OSError):
            self.socket.shutdown(socket.SHUT_RDWR)
        self.socket.close()
        self.thread.join(timeout=2)


def run(*args):
    """Startet das Programm und liefert (Rückgabewert, Ausgabe)."""
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        code = netzcheck.main([str(arg) for arg in args])
    return code, output.getvalue()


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


class IdentifyTests(unittest.TestCase):
    def test_services(self):
        cases = {
            "SSH-2.0-OpenSSH_9.6\r\n": ("SSH", "SSH-2.0-OpenSSH_9.6"),
            "HTTP/1.0 200 OK\r\nServer: nginx\r\n\r\n": ("HTTP", "nginx"),
            "HTTP/1.0 200 OK\r\n\r\n": ("HTTP", ""),
            "RFB 003.008\n": ("VNC", "RFB 003.008"),
            "+OK bereit\r\n": ("POP3", "+OK bereit"),
            "* OK bereit\r\n": ("IMAP", "* OK bereit"),
            "220 Mein FTP Server\r\n": ("FTP", "220 Mein FTP Server"),
            "220 mail ESMTP\r\n": ("SMTP", "220 mail ESMTP"),
            "irgendwas": ("", "irgendwas"),
            "": ("", ""),
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(netzcheck.identify(text), expected)

    def test_removes_control_characters(self):
        self.assertEqual(netzcheck.identify("SSH-\x1b[31mrot")[1], "SSH-[31mrot")

    def test_name_missing(self):
        with mock.patch("socket.gethostbyaddr", side_effect=socket.herror):
            self.assertEqual(netzcheck.get_name("192.168.0.1"), "")


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.server = FakeServer(b"SSH-2.0-Test\r\n")
        self.port = self.server.port
        self.addCleanup(self.server.close)

    def test_finds_open_port(self):
        self.assertEqual(netzcheck.scan(["127.0.0.1"], [self.port]), [("127.0.0.1", self.port)])

    def test_ignores_closed_port(self):
        self.server.close()
        self.assertEqual(netzcheck.scan(["127.0.0.1"], [self.port]), [])

    def test_reports_progress(self):
        steps = []
        netzcheck.scan(["127.0.0.1"], [self.port, 1], progress=lambda *step: steps.append(step))
        self.assertEqual(steps, [(1, 2), (2, 2)])

    def test_detects_service_on_unusual_port(self):
        result = netzcheck.add_details([("127.0.0.1", self.port)])[0]
        self.assertEqual((result["service"], result["confirmed"]), ("SSH", True))

    def test_fast_mode_skips_detection(self):
        result = netzcheck.add_details([("127.0.0.1", self.port)], details=False)[0]
        self.assertEqual((result["service"], result["confirmed"]), ("unbekannt", False))

    def test_sorts_by_risk(self):
        found = [("192.168.0.1", 443), ("192.168.0.1", 23), ("192.168.0.1", 445)]
        results = netzcheck.add_details(found, details=False)
        self.assertEqual([r["port"] for r in results], [23, 445, 443])


class ReportTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.server = FakeServer(b"SSH-2.0-Test\r\n")
        self.addCleanup(self.server.close)

    def test_escapes_html(self):
        results = netzcheck.add_details([("127.0.0.1", 22)], details=False)
        results[0].update(name="<script>", banner="<script>")
        self.assertNotIn("<script>", netzcheck.render_html(results, "<script>", "heute"))

    def test_writes_html(self):
        path = self.folder / "report.html"
        code, _ = run("127.0.0.1", "-p", self.server.port, "-o", path)
        self.assertEqual(code, 0)
        self.assertIn(str(self.server.port), path.read_text(encoding="utf-8"))

    def test_compares_reports(self):
        path = self.folder / "report.json"
        port = self.server.port
        run("127.0.0.1", "-p", port, "-o", path)
        saved = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual([r["port"] for r in saved["results"]], [port])

        _, output = run("127.0.0.1", "-p", port, "-c", path)
        self.assertIn("0 neu offen, 0 geschlossen", output)

        self.server.close()
        _, output = run("127.0.0.1", "-p", port, "-c", path)
        self.assertIn("0 neu offen, 1 geschlossen", output)

    def test_marks_only_covered_ports_as_new(self):
        results = netzcheck.add_details([("127.0.0.1", 22), ("127.0.0.1", 80)], details=False)
        old = {"hosts": {"127.0.0.1"}, "ports": {22}, "open": set()}
        netzcheck.compare(results, ["127.0.0.1"], [22, 80], old)
        self.assertEqual({r["port"]: r["new"] for r in results}, {22: True, 80: False})

    def test_rejects_broken_report(self):
        path = self.folder / "kaputt.json"
        for text in ("kein json", "[]", "{}"):
            path.write_text(text, encoding="utf-8")
            with self.subTest(text=text), self.assertRaises(ValueError):
                netzcheck.load_report(path)


if __name__ == "__main__":
    unittest.main()
