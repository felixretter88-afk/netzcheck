import contextlib
import http.client
import io
import json
import socket
import tempfile
import threading
import time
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
        attack = '"><script>alert(1)</script>'
        results[0].update(name=attack, banner=attack)
        page = netzcheck.render_html(results, attack, attack)
        self.assertNotIn(attack, page)
        self.assertNotIn("<script>alert", page)
        self.assertEqual(page.count("<script"), 1)  # nur das eigene Skript
        self.assertIn("&lt;script&gt;alert(1)", page)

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


class ViewTests(unittest.TestCase):
    def test_guesses_kind(self):
        cases = [
            ("192.168.0.2", "drucker.local", set(), "printer"),
            ("192.168.0.2", "mein-nas.fritz.box", {445}, "storage"),
            ("192.168.0.2", "ananas.local", {445}, "unknown"),
            ("192.168.0.2", "", {631}, "printer"),
            ("192.168.0.1", "", {53, 80}, "router"),
            ("127.0.0.1", "", {53}, "computer"),
        ]
        for host, name, ports, kind in cases:
            with self.subTest(name=name, ports=ports):
                self.assertEqual(netzcheck.kind_of(host, name, ports), kind)

    def test_every_service_has_a_text(self):
        for service in [*netzcheck.SERVICES, "unbekannt"]:
            self.assertIn(service, netzcheck.TEXTS)

    def test_empty_report(self):
        self.assertIn("Keine offenen Ports gefunden", netzcheck.render_html([], "192.168.0.0/24", "heute"))


class WebTests(unittest.TestCase):
    def setUp(self):
        self.server = netzcheck.create_server()
        self.address = f"127.0.0.1:{self.server.server_port}"
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def ask(self, path, data=None, method="POST", **headers):
        connection = http.client.HTTPConnection(self.address, timeout=5)
        self.addCleanup(connection.close)
        send = {"Content-Type": "application/json", "X-Netzcheck-Token": self.server.token}
        send.update({key.replace("_", "-"): value for key, value in headers.items()})
        connection.request(method, path, json.dumps(data or {}), send)
        response = connection.getresponse()
        return response.status, response.read().decode("utf-8"), response

    def wait(self):
        for _ in range(500):
            state = json.loads(self.ask("/api/status")[1])
            if state["phase"] not in netzcheck.RUNNING:
                return state
            time.sleep(0.01)
        self.fail("Prüfung wird nicht fertig")

    def test_page_has_policy_but_no_token(self):
        status, page, response = self.ask("/", method="GET")
        self.assertEqual(status, 200)
        self.assertNotIn(self.server.token, page)
        policy = response.getheader("Content-Security-Policy")
        self.assertIn("default-src 'none'", policy)
        self.assertNotIn("unsafe", policy)

    def test_rejects_foreign_requests(self):
        self.assertEqual(self.ask("/", method="GET", Host="boese.example")[0], 403)
        self.assertEqual(self.ask("/api/info", Host="boese.example")[0], 403)
        self.assertEqual(self.ask("/api/info", Origin="http://boese.example")[0], 403)
        self.assertEqual(self.ask("/api/info", X_Netzcheck_Token="falsch")[0], 403)
        self.assertEqual(self.ask("/api/info", method="GET")[0], 405)

    def test_rejects_large_body(self):
        self.assertEqual(self.ask("/api/compare", Content_Length=str(netzcheck.MAX_BODY + 1))[0], 413)

    def test_rejects_public_target(self):
        status, text, _ = self.ask("/api/start", {"target": "8.8.8.8"})
        self.assertEqual(status, 400)
        self.assertIn("Nur private Netze", text)
        self.assertEqual(self.server.job.phase, "idle")

    def test_scan_and_compare_with_run_before(self):
        fake = FakeServer(b"SSH-2.0-Test\r\n")
        self.addCleanup(fake.close)
        options = {"target": "127.0.0.1", "ports": "custom", "custom": str(fake.port)}
        self.assertEqual(self.ask("/api/start", options)[0], 200)
        self.assertEqual(len(self.wait()["found"]), 1)
        self.assertIn("Dieser PC", json.loads(self.ask("/api/result")[1])["html"])
        saved = json.loads(json.loads(self.ask("/api/export", {"format": "json"})[1])["content"])
        self.assertEqual(saved["results"][0]["port"], fake.port)

        fake.close()
        self.ask("/api/start", options)
        self.wait()
        self.assertEqual(self.server.job.closed, [("127.0.0.1", fake.port)])

    def test_cancel(self):
        def slow(*_):
            time.sleep(0.01)
            return False

        with mock.patch.object(netzcheck, "is_open", slow):
            self.ask("/api/start", {"target": "192.168.0.0/24"})
            self.assertEqual(self.ask("/api/start", {"target": "127.0.0.1"})[0], 409)
            self.ask("/api/cancel")
            self.assertEqual(self.wait()["phase"], "cancelled")
        self.assertEqual(self.ask("/api/result")[0], 409)


if __name__ == "__main__":
    unittest.main()
