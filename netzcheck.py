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
ALLOWED_NETWORKS = [
    ipaddress.IPv4Network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
]

# Port -> (Dienst, Hinweis). Ein leerer Hinweis heißt: normalerweise unkritisch.
KNOWN_PORTS = {
    21: ("FTP", "Überträgt Passwörter unverschlüsselt, besser SFTP verwenden"),
    22: ("SSH", ""),
    23: ("Telnet", "Unverschlüsselt, durch SSH ersetzen"),
    25: ("SMTP", ""),
    53: ("DNS", ""),
    80: ("HTTP", "Unverschlüsselt, wenn möglich HTTPS verwenden"),
    110: ("POP3", "Oft unverschlüsselt, besser POP3S (995)"),
    139: ("NetBIOS", "Nur freigeben, wenn wirklich gebraucht"),
    143: ("IMAP", "Oft unverschlüsselt, besser IMAPS (993)"),
    443: ("HTTPS", ""),
    445: ("SMB", "Nie ins Internet freigeben"),
    631: ("IPP/Drucker", ""),
    1883: ("MQTT", "Meist unverschlüsselt, Zugriff prüfen"),
    3306: ("MySQL", "Datenbank sollte nicht im ganzen Netz erreichbar sein"),
    3389: ("RDP", "Nie direkt ins Internet freigeben"),
    5432: ("PostgreSQL", "Datenbank sollte nicht im ganzen Netz erreichbar sein"),
    5900: ("VNC", "Oft schwach geschützt, Passwort prüfen"),
    6379: ("Redis", "Oft ohne Passwort, Zugriff einschränken"),
    8080: ("HTTP-Alt", "Oft eine Admin-Oberfläche, Zugriff prüfen"),
    8443: ("HTTPS-Alt", ""),
}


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


def scan(hosts, ports, timeout=0.5, workers=100):
    """Prüft alle Kombinationen parallel und liefert die offenen Ports."""
    jobs = [(host, port) for host in hosts for port in ports]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        states = pool.map(lambda job: is_open(*job, timeout), jobs)
        found = [job for job, state in zip(jobs, states) if state]
    results = []
    for host, port in found:
        service, note = KNOWN_PORTS.get(port, ("unbekannt", "Prüfen, welcher Dienst hier läuft"))
        results.append({"host": host, "port": port, "service": service, "note": note})
    return results


def render_html(results, target, created):
    """Baut den Report als eigenständige HTML-Seite."""
    rows = "\n".join(
        "<tr>"
        + "".join(f"<td>{html.escape(str(r[key]))}</td>" for key in ("host", "port", "service", "note"))
        + "</tr>"
        for r in results
    ) or '<tr><td colspan="4">Keine offenen Ports gefunden.</td></tr>'
    return f"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>netzcheck Report</title>
<style>
body {{ font-family: system-ui, sans-serif; max-width: 900px; margin: 2rem auto; padding: 0 1rem; color: #1d2733; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ text-align: left; padding: .6rem; border-bottom: 1px solid #d5dce3; }}
th {{ background: #eef2f5; }}
</style>
</head>
<body>
<h1>netzcheck Report</h1>
<p>Ziel: {html.escape(target)}<br>Erstellt: {html.escape(created)}<br>Offene Ports: {len(results)}</p>
<table>
<thead><tr><th>Host</th><th>Port</th><th>Dienst</th><th>Hinweis</th></tr></thead>
<tbody>
{rows}
</tbody>
</table>
</body>
</html>
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description="Findet offene TCP-Ports im eigenen Netzwerk.")
    parser.add_argument("target", help="private IP oder Netz, z. B. 192.168.0.0/24")
    parser.add_argument("-p", "--ports", help="z. B. 22,80,8000-8010 (Standard: bekannte Ports)")
    parser.add_argument("-t", "--timeout", type=float, default=0.5, help="Sekunden pro Port (Standard: 0.5)")
    parser.add_argument("-o", "--output", type=Path, help="Report speichern (.html oder .json)")
    args = parser.parse_args(argv)

    try:
        hosts = parse_target(args.target)
        ports = parse_ports(args.ports) if args.ports else sorted(KNOWN_PORTS)
    except ValueError as error:
        parser.error(str(error))
    if not 0 < args.timeout <= 60:
        parser.error("Timeout muss zwischen 0 und 60 Sekunden liegen")
    if args.output and args.output.suffix.lower() not in (".html", ".json"):
        parser.error("Report muss auf .html oder .json enden")

    print(f"Prüfe {len(hosts)} Adresse(n) mit je {len(ports)} Port(s) ...")
    results = scan(hosts, ports, args.timeout)
    for r in results:
        print(f"{r['host']:<15}  {r['port']:>5}  {r['service']:<12} {r['note']}".rstrip())
    print(f"Fertig, offene Ports: {len(results)}")

    if args.output:
        created = datetime.now().strftime("%d.%m.%Y %H:%M")
        if args.output.suffix.lower() == ".json":
            data = {"target": args.target, "created": created, "results": results}
            content = json.dumps(data, ensure_ascii=False, indent=2)
        else:
            content = render_html(results, args.target, created)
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
