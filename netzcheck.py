#!/usr/bin/env python3
"""netzcheck - findet offene TCP-Ports im eigenen Netzwerk und schreibt einen Report."""

import argparse
import html
import ipaddress
import json
import socket
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

MAX_HOSTS = 1024
MAX_CHECKS = 500_000
ALLOWED_NETWORKS = [
    ipaddress.IPv4Network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
]

RISKS = ("hoch", "mittel", "niedrig")

# Port -> (Dienst, Risiko, Hinweis)
KNOWN_PORTS = {
    21: ("FTP", "hoch", "Überträgt Passwörter unverschlüsselt, besser SFTP verwenden"),
    22: ("SSH", "niedrig", "Starkes Passwort oder Schlüssel verwenden"),
    23: ("Telnet", "hoch", "Unverschlüsselt, durch SSH ersetzen"),
    25: ("SMTP", "mittel", "Mailserver, nur wenn wirklich gebraucht"),
    53: ("DNS", "niedrig", "Beim Router normal"),
    80: ("HTTP", "niedrig", "Unverschlüsselt, wenn möglich HTTPS verwenden"),
    110: ("POP3", "mittel", "Oft unverschlüsselt, besser POP3S (995)"),
    139: ("NetBIOS", "mittel", "Nur freigeben, wenn wirklich gebraucht"),
    143: ("IMAP", "mittel", "Oft unverschlüsselt, besser IMAPS (993)"),
    443: ("HTTPS", "niedrig", "Verschlüsselte Webseite"),
    445: ("SMB", "mittel", "Dateifreigabe, nie ins Internet freigeben"),
    631: ("IPP/Drucker", "niedrig", "Bei Druckern normal"),
    1883: ("MQTT", "mittel", "Meist unverschlüsselt, Zugriff prüfen"),
    3306: ("MySQL", "mittel", "Datenbank sollte nicht im ganzen Netz erreichbar sein"),
    3389: ("RDP", "hoch", "Fernsteuerung, nie direkt ins Internet freigeben"),
    5432: ("PostgreSQL", "mittel", "Datenbank sollte nicht im ganzen Netz erreichbar sein"),
    5900: ("VNC", "hoch", "Fernsteuerung, oft schwach geschützt, Passwort prüfen"),
    6379: ("Redis", "hoch", "Oft ohne Passwort, Zugriff einschränken"),
    8080: ("HTTP-Alt", "mittel", "Oft eine Admin-Oberfläche, Zugriff prüfen"),
    8443: ("HTTPS-Alt", "niedrig", "Oft eine Admin-Oberfläche, Zugriff prüfen"),
}
UNKNOWN = ("unbekannt", "mittel", "Prüfen, welcher Dienst hier läuft")
SERVICES = {info[0]: info for info in KNOWN_PORTS.values()}

# Nur hier wird aktiv nachgefragt. Andere Geräte (z. B. Drucker auf 9100)
# könnten mit einer Web-Anfrage nichts anfangen.
HTTP_PORTS = {80, 8000, 8008, 8080, 8081, 8888}


def parse_ports(text):
    """Macht aus '22,80,8000-8010' eine sortierte Liste ohne Duplikate."""
    ports = set()
    for part in text.split(","):
        start, dash, end = part.strip().partition("-")
        try:
            first = int(start)
            last = int(end) if dash else first
        except ValueError:
            raise ValueError(f"Ungültiger Port: {part.strip()!r}") from None
        if not 1 <= first <= last <= 65535:
            raise ValueError(f"Port außerhalb von 1-65535: {part.strip()!r}")
        ports.update(range(first, last + 1))
    return sorted(ports)


def parse_target(text):
    """Liefert alle Adressen eines privaten IPv4-Ziels (einzelne IP oder CIDR)."""
    try:
        network = ipaddress.IPv4Network(text, strict=False)
    except ValueError:
        raise ValueError(f"Ungültiges Ziel: {text!r} (Beispiel: 192.168.0.0/24)") from None
    if not any(network.subnet_of(allowed) for allowed in ALLOWED_NETWORKS):
        raise ValueError("Nur private Netze und localhost sind erlaubt")
    if network.num_addresses > MAX_HOSTS:
        raise ValueError(f"Netz zu groß, maximal {MAX_HOSTS} Adressen")
    return [str(ip) for ip in network.hosts()]


def is_open(host, port, timeout):
    """True, wenn eine TCP-Verbindung zustande kommt."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan(hosts, ports, timeout=0.5, workers=100, progress=None):
    """Prüft alle Kombinationen parallel und liefert (host, port) der offenen Ports."""
    jobs = [(host, port) for host in hosts for port in ports]
    found = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        states = pool.map(lambda job: is_open(*job, timeout), jobs)
        for done, (job, state) in enumerate(zip(jobs, states), start=1):
            if state:
                found.append(job)
            if progress:
                progress(done, len(jobs))
    return found


def show_progress(done, total):
    """Zeichnet einen Fortschrittsbalken, aber nur bei ganzen Prozentschritten."""
    percent = done * 100 // total
    if done == total or percent != (done - 1) * 100 // total:
        bar = "#" * (percent // 5)
        end = "\n" if done == total else ""
        print(f"\r[{bar:<20}] {percent:>3} %", end=end, file=sys.stderr, flush=True)


def get_name(host):
    """Sucht den Gerätenamen zu einer IP, leerer Text wenn es keinen gibt."""
    try:
        return socket.gethostbyaddr(host)[0]
    except OSError:
        return ""


def read_banner(host, port, timeout):
    """Liest, womit sich ein Dienst meldet. Webserver werden kurz angefragt."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as conn:
            conn.settimeout(max(timeout, 1))
            if port in HTTP_PORTS:
                conn.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            return conn.recv(1024).decode("utf-8", "replace")
    except OSError:
        return ""


def identify(text):
    """Erkennt den Dienst an seiner Antwort und liefert (Dienst, kurze Info)."""
    lines = text.splitlines()
    first = lines[0] if lines else ""
    upper = first.upper()
    service, info = "", first
    if first.startswith("SSH-"):
        service = "SSH"
    elif first.startswith("HTTP/"):
        service = "HTTP"
        servers = [line[7:].strip() for line in lines if line.lower().startswith("server:")]
        info = servers[0] if servers else ""
    elif first.startswith("RFB "):
        service = "VNC"
    elif first.startswith("+OK"):
        service = "POP3"
    elif first.startswith("* OK"):
        service = "IMAP"
    elif first.startswith("220") and "FTP" in upper:
        service = "FTP"
    elif first.startswith("220") and "SMTP" in upper:
        service = "SMTP"
    return service, "".join(char for char in info if char.isprintable())[:80]


def add_details(found, timeout=0.5, details=True):
    """Ergänzt offene Ports um Name, Dienst, Risiko und Hinweis, Wichtiges zuerst."""
    names, banners = {}, [""] * len(found)
    if details and found:
        hosts = sorted({host for host, _ in found})
        with ThreadPoolExecutor(max_workers=50) as pool:
            name_results = pool.map(get_name, hosts)
            banners = list(pool.map(lambda job: read_banner(*job, timeout), found))
            names = dict(zip(hosts, name_results))

    results = []
    for (host, port), text in zip(found, banners):
        service, risk, note = KNOWN_PORTS.get(port, UNKNOWN)
        detected, banner = identify(text)
        if detected and not service.startswith(detected):
            service, risk, note = SERVICES[detected]
        results.append({
            "host": host,
            "name": names.get(host, ""),
            "port": port,
            "service": service,
            "confirmed": bool(detected),
            "banner": banner,
            "risk": risk,
            "note": note,
            "new": False,
        })
    results.sort(key=lambda r: (RISKS.index(r["risk"]), ipaddress.IPv4Address(r["host"]), r["port"]))
    return results


def load_report(path):
    """Lädt einen früheren JSON-Report und prüft, ob er brauchbar ist."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {
            "hosts": set(parse_target(data["target"])),
            "ports": {int(port) for port in data["ports"]},
            "open": {(str(r["host"]), int(r["port"])) for r in data["results"]},
        }
    except OSError as error:
        raise ValueError(f"Alter Report nicht lesbar: {error}") from None
    except (ValueError, KeyError, TypeError):
        raise ValueError(f"{path} ist kein passender netzcheck-Report (.json)") from None


def compare(results, hosts, ports, old):
    """Markiert neue Ports und liefert die geschlossenen.

    Verglichen wird nur, was in beiden Durchläufen geprüft wurde.
    """
    for r in results:
        covered = r["host"] in old["hosts"] and r["port"] in old["ports"]
        r["new"] = covered and (r["host"], r["port"]) not in old["open"]
    now = {(r["host"], r["port"]) for r in results}
    hosts, ports = set(hosts), set(ports)
    closed = [job for job in old["open"] - now if job[0] in hosts and job[1] in ports]
    return sorted(closed, key=lambda job: (ipaddress.IPv4Address(job[0]), job[1]))


def render_html(results, target, created, closed=()):
    """Baut den Report als eigenständige HTML-Seite."""
    def esc(value):
        return html.escape(str(value))

    rows = []
    for r in results:
        device = esc(r["host"]) + (f"<small>{esc(r['name'])}</small>" if r["name"] else "")
        extra = r["banner"] or ("erkannt" if r["confirmed"] else "laut Portnummer")
        new = ' <span class="badge neu">neu</span>' if r["new"] else ""
        rows.append(
            f"<tr><td><span class=\"badge {esc(r['risk'])}\">{esc(r['risk'])}</span>{new}</td>"
            f"<td>{device}</td><td>{esc(r['port'])}</td>"
            f"<td>{esc(r['service'])}<small>{esc(extra)}</small></td><td>{esc(r['note'])}</td></tr>"
        )
    body = "\n".join(rows) or '<tr><td colspan="5">Keine offenen Ports gefunden.</td></tr>'
    counts = " ".join(
        f'<span class="badge {risk}">{sum(r["risk"] == risk for r in results)} {risk}</span>' for risk in RISKS
    )
    gone = ""
    if closed:
        items = "".join(f"<li>{esc(host)}, Port {esc(port)}</li>" for host, port in closed)
        gone = f"<h2>Seit dem letzten Mal geschlossen</h2><ul>{items}</ul>"
    return f"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>netzcheck Report</title>
<style>
:root {{ color-scheme: light dark; --bg: #fff; --text: #1d2733; --line: #d5dce3; --soft: #5b6875; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg: #14191f; --text: #e6ebf0; --line: #333d47; --soft: #a3afbb; }} }}
body {{ font-family: system-ui, sans-serif; max-width: 1000px; margin: 2rem auto; padding: 0 1rem; background: var(--bg); color: var(--text); }}
.scroll {{ overflow-x: auto; }}
table {{ border-collapse: collapse; width: 100%; min-width: 640px; }}
th, td {{ text-align: left; vertical-align: top; padding: .6rem; border-bottom: 1px solid var(--line); }}
small {{ display: block; color: var(--soft); }}
.badge {{ display: inline-block; padding: .1rem .5rem; border-radius: .4rem; font-size: .85rem; font-weight: 600; }}
.hoch {{ background: #b3261e; color: #fff; }}
.mittel {{ background: #f2c14e; color: #2b2000; }}
.niedrig {{ background: #2e7d4f; color: #fff; }}
.neu {{ background: #2457a6; color: #fff; }}
</style>
</head>
<body>
<h1>netzcheck Report</h1>
<p>Ziel: {esc(target)}<br>Erstellt: {esc(created)}<br>Offene Ports: {len(results)}</p>
<p>Risiko: {counts}</p>
<div class="scroll">
<table>
<thead><tr><th>Risiko</th><th>Gerät</th><th>Port</th><th>Dienst</th><th>Hinweis</th></tr></thead>
<tbody>
{body}
</tbody>
</table>
</div>
{gone}
</body>
</html>
"""


def print_results(results, closed, compared):
    """Gibt die Ergebnisse im Terminal aus."""
    for r in results:
        device = f"{r['host']} ({r['name']})" if r["name"] else r["host"]
        mark = " NEU" if r["new"] else ""
        print(f"[{r['risk']}]{mark} {device}  Port {r['port']}  {r['service']}")
        if r["banner"]:
            print(f"    Meldet sich als: {r['banner']}")
        print(f"    {r['note']}")
    counts = ", ".join(f"{sum(r['risk'] == risk for r in results)} {risk}" for risk in RISKS)
    print(f"\nFertig, offene Ports: {len(results)} (Risiko: {counts})")
    if compared:
        print(f"Vergleich: {sum(r['new'] for r in results)} neu offen, {len(closed)} geschlossen")
        for host, port in closed:
            print(f"    Geschlossen: {host}  Port {port}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Findet offene TCP-Ports im eigenen Netzwerk.")
    parser.add_argument("target", help="private IP oder Netz, z. B. 192.168.0.0/24")
    parser.add_argument("-p", "--ports", help="z. B. 22,80,8000-8010 (Standard: bekannte Ports)")
    parser.add_argument("-t", "--timeout", type=float, default=0.5, help="Sekunden pro Port (Standard: 0.5)")
    parser.add_argument("-o", "--output", type=Path, help="Report speichern (.html oder .json)")
    parser.add_argument("-c", "--compare", type=Path, help="mit einem früheren JSON-Report vergleichen")
    parser.add_argument("--fast", action="store_true", help="ohne Gerätenamen und Diensterkennung")
    args = parser.parse_args(argv)

    try:
        hosts = parse_target(args.target)
        ports = parse_ports(args.ports) if args.ports else sorted(KNOWN_PORTS)
        old = load_report(args.compare) if args.compare else None
    except ValueError as error:
        parser.error(str(error))
    if len(hosts) * len(ports) > MAX_CHECKS:
        parser.error(f"Zu viele Prüfungen, maximal {MAX_CHECKS}. Weniger Adressen oder Ports angeben")
    if not 0 < args.timeout <= 60:
        parser.error("Timeout muss zwischen 0 und 60 Sekunden liegen")
    if args.output and args.output.suffix.lower() not in (".html", ".json"):
        parser.error("Report muss auf .html oder .json enden")

    print(f"Prüfe {len(hosts)} Adresse(n) mit je {len(ports)} Port(s) ...")
    progress = show_progress if sys.stderr.isatty() else None
    found = scan(hosts, ports, args.timeout, progress=progress)
    results = add_details(found, args.timeout, details=not args.fast)
    closed = compare(results, hosts, ports, old) if old else []
    print_results(results, closed, compared=bool(old))

    if args.output:
        created = datetime.now().strftime("%d.%m.%Y %H:%M")
        if args.output.suffix.lower() == ".json":
            data = {"target": args.target, "created": created, "ports": ports, "results": results}
            content = json.dumps(data, ensure_ascii=False, indent=2)
        else:
            content = render_html(results, args.target, created, closed)
        try:
            args.output.write_text(content, encoding="utf-8")
        except OSError as error:
            print(f"Report konnte nicht gespeichert werden: {error}", file=sys.stderr)
            return 1
        print(f"Report gespeichert: {args.output}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("\nAbgebrochen.")
