#!/usr/bin/env python3
"""netzcheck - findet offene TCP-Ports im eigenen Netzwerk und schreibt einen Report."""

import argparse
import base64
import hashlib
import hmac
import html
import ipaddress
import json
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MAX_HOSTS = 1024
MAX_CHECKS = 500_000
ALLOWED_NETWORKS = [
    ipaddress.IPv4Network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
]

NAMES_FILE = Path.home() / ".netzcheck.json"
MAX_NAME = 40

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


def scan(hosts, ports, timeout=0.5, workers=100, progress=None, on_open=None, cancel=None):
    """Prüft alle Kombinationen parallel und liefert (host, port) der offenen Ports.

    on_open wird sofort bei jedem offenen Port aufgerufen (aus einem Arbeits-Thread),
    cancel ist ein threading.Event, mit dem sich der Durchlauf abbrechen lässt.
    """
    def check(job):
        if cancel is not None and cancel.is_set():
            return False
        state = is_open(*job, timeout)
        if state and on_open:
            on_open(job)
        return state

    jobs = [(host, port) for host in hosts for port in ports]
    found = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        states = pool.map(check, jobs)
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


def own_ip():
    """Die eigene Adresse im Heimnetz. Ein UDP-"connect" wählt nur den Weg, es wird nichts gesendet."""
    for probe in ("10.255.255.254", "192.168.255.254", "172.31.255.254"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect((probe, 9))
                ip = sock.getsockname()[0]
        except OSError:
            continue
        address = ipaddress.IPv4Address(ip)
        if not address.is_loopback and any(address in net for net in ALLOWED_NETWORKS):
            return ip
    return None


def parse_neighbors(text):
    """Liest IP und MAC aus der Nachbarliste von Linux, Windows oder macOS."""
    found = {}
    pattern = r"(\d+\.\d+\.\d+\.\d+)\)?\s+(?:at\s+|0x\w+\s+0x\w+\s+)?((?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2})\b"
    for ip, mac in re.findall(pattern, text):
        parts = [int(part, 16) for part in re.split("[:-]", mac)]
        if any(parts) and not parts[0] & 1:  # keine leeren, Rundruf- oder Gruppenadressen
            found[ip] = ":".join(f"{part:02x}" for part in parts)
    return found


def neighbors():
    """Geräte, die der eigene PC gerade im Netz gesehen hat, auch ohne offene Ports."""
    try:
        text = Path("/proc/net/arp").read_text(encoding="ascii", errors="replace")
    except OSError:
        try:
            text = subprocess.run(
                ["arp", "-a"] if sys.platform == "win32" else ["arp", "-an"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            ).stdout.decode("ascii", "replace")
        except (OSError, subprocess.SubprocessError):
            return {}
    return parse_neighbors(text)


def get_names(hosts):
    with ThreadPoolExecutor(max_workers=50) as pool:
        return dict(zip(hosts, pool.map(get_name, hosts)))


def device_key(device):
    """Woran ein Gerät wiedererkannt wird: an der MAC, sonst an der IP."""
    return device["mac"] or device["host"]


def find_devices(found, hosts, macs, own=None, names=None):
    """Alle Geräte im geprüften Bereich: mit offenen Ports, aus der Nachbarliste und der eigene PC."""
    allowed, names = set(hosts), names or {}
    seen = {host for host, _ in found} | (set(macs) & allowed) | ({own} & allowed)
    return [
        {"host": host, "mac": macs.get(host, ""), "name": names.get(host, ""), "label": "", "kind": "",
         "own": host == own or host.startswith("127."), "new": False}
        for host in sorted(seen, key=ipaddress.IPv4Address)
    ]


def load_labels():
    """Die selbst vergebenen Namen. Fehlt die Datei, gibt es noch keine."""
    try:
        data = json.loads(NAMES_FILE.read_text(encoding="utf-8"))
        return {
            str(key): {"name": str(entry["name"])[:MAX_NAME], "kind": entry["kind"] if entry["kind"] in KINDS else ""}
            for key, entry in data["names"].items()
        }
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise ValueError(f"Die Datei mit deinen Namen ist nicht lesbar: {NAMES_FILE}") from None


def save_label(key, name, kind):
    """Merkt sich Name und Art eines Geräts, beides leer löscht den Eintrag."""
    labels = load_labels()
    if name or kind:
        labels[key] = {"name": name, "kind": kind}
    else:
        labels.pop(key, None)
    temporary = NAMES_FILE.with_name(NAMES_FILE.name + ".neu")
    temporary.write_text(json.dumps({"names": labels}, ensure_ascii=False, indent=2), encoding="utf-8")
    temporary.replace(NAMES_FILE)


def apply_labels(devices):
    try:
        labels = load_labels()
    except ValueError:
        labels = {}
    for device in devices:
        entry = labels.get(device_key(device), {"name": "", "kind": ""})
        device["label"], device["kind"] = entry["name"], entry["kind"]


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


def add_details(found, timeout=0.5, details=True, names=None):
    """Ergänzt offene Ports um Name, Dienst, Risiko und Hinweis, Wichtiges zuerst."""
    names, banners = names or {}, [""] * len(found)
    if details and found:
        with ThreadPoolExecutor(max_workers=50) as pool:
            banners = list(pool.map(lambda job: read_banner(*job, timeout), found))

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


def parse_report(text, label):
    """Liest einen früheren JSON-Report aus einem Text und prüft, ob er brauchbar ist."""
    try:
        data = json.loads(text)
        seen = {str(d["mac"] or d["host"]) for d in data["devices"]} if "devices" in data else None
        return {
            "seen": seen,
            "hosts": set(parse_target(data["target"])),
            "ports": {int(port) for port in data["ports"]},
            "open": {(str(ipaddress.IPv4Address(r["host"])), int(r["port"])) for r in data["results"]},
        }
    except (ValueError, KeyError, TypeError, ArithmeticError, RecursionError):
        raise ValueError(f"{label} ist kein passender netzcheck-Report (.json)") from None


def load_report(path):
    """Lädt einen früheren JSON-Report aus einer Datei."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise ValueError(f"Alter Report nicht lesbar: {error}") from None
    except UnicodeError:
        raise ValueError(f"{path} ist kein passender netzcheck-Report (.json)") from None
    return parse_report(text, path)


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


# ----------------------------------------------------------------------------
# Aussehen: HTML-Report und Oberfläche
# Alles, was aus dem Netzwerk kommt (Namen, Antworten), läuft durch esc().
# ----------------------------------------------------------------------------

GROUPS = {"hoch": "Gleich ansehen", "neu": "Neu im Netz", "mittel": "Bei Gelegenheit prüfen", "niedrig": "Unauffällig", "nichts": "Nichts offen"}
GROUP_ORDER = tuple(GROUPS)

# Dienst -> (kurz für die Liste, Überschrift, was das ist, was du tun kannst)
TEXTS = {
    "FTP": (
        "Dateizugriff ohne Schutz",
        "Passwörter gehen hier lesbar durchs Netz",
        "Auf dem Gerät läuft FTP zum Übertragen von Dateien. Andere im Netz können Passwort und Dateien mitlesen.",
        ("FTP am Gerät abschalten.", "Für Dateien stattdessen SFTP verwenden."),
    ),
    "SSH": (
        "Fernzugriff, verschlüsselt",
        "Anmelden aus der Ferne ist möglich",
        "Mit SSH bedient man ein Gerät über die Kommandozeile. Die Verbindung ist verschlüsselt.",
        ("Ein starkes Passwort oder besser einen Schlüssel verwenden.",),
    ),
    "Telnet": (
        "Fernzugriff ohne Schutz",
        "Jemand im Netz könnte das Passwort mitlesen",
        "Mit Telnet bedient man ein Gerät aus der Ferne. Alles geht dabei unverschlüsselt durchs Netz.",
        ("Telnet am Gerät abschalten.", "Wenn du Fernzugriff brauchst, SSH verwenden."),
    ),
    "SMTP": (
        "Mailserver",
        "Hier läuft ein Mailserver",
        "Das Gerät nimmt E-Mails an. Zu Hause braucht man das selten.",
        ("Prüfen, welches Programm das ist.", "Abschalten, wenn du es nicht brauchst."),
    ),
    "DNS": (
        "Namensauflösung",
        "Das Gerät übersetzt Internetnamen",
        "DNS macht aus Namen wie example.org eine Adresse. Beim Router ist das normal.",
        ("Bei anderen Geräten prüfen, ob das so gewollt ist.",),
    ),
    "HTTP": (
        "Webseite",
        "Das Gerät hat eine Webseite",
        "Oft sind das die Einstellungen eines Geräts. Eingaben gehen hier unverschlüsselt durchs Netz.",
        ("HTTPS verwenden, wenn das Gerät es anbietet.", "Das Standardpasswort ändern."),
    ),
    "POP3": (
        "E-Mail-Abruf",
        "E-Mails lassen sich hier abholen",
        "Über POP3 holen Mailprogramme ihre Post, oft unverschlüsselt.",
        ("Auf POP3S (Port 995) umstellen.",),
    ),
    "NetBIOS": (
        "Windows-Freigabe",
        "Das Gerät meldet sich für Windows-Freigaben",
        "Ein älterer Dienst, über den sich Windows-Geräte im Netz finden.",
        ("Nur eingeschaltet lassen, wenn du Freigaben brauchst.",),
    ),
    "IMAP": (
        "E-Mail-Abruf",
        "E-Mails lassen sich hier lesen",
        "Über IMAP lesen Mailprogramme ihre Post, oft unverschlüsselt.",
        ("Auf IMAPS (Port 993) umstellen.",),
    ),
    "HTTPS": (
        "Verschlüsselte Webseite",
        "Das Gerät hat eine verschlüsselte Webseite",
        "Oft sind das die Einstellungen eines Geräts. Die Verbindung ist verschlüsselt.",
        ("Das Standardpasswort ändern, falls noch nicht geschehen.",),
    ),
    "SMB": (
        "Dateifreigabe",
        "Dateien könnten für andere sichtbar sein",
        "Das Gerät gibt Ordner oder Drucker im Netz frei. Bei einem Netzwerkspeicher ist das normal.",
        ("Prüfen, welche Ordner freigegeben sind.", "Diesen Port nie ins Internet freigeben."),
    ),
    "IPP/Drucker": (
        "Druckdienst",
        "Das Gerät nimmt Druckaufträge an",
        "Darüber schicken Geräte im Netz etwas an einen Drucker. Bei einem Drucker ist das normal.",
        ("Bei anderen Geräten prüfen, ob du das brauchst.",),
    ),
    "MQTT": (
        "Smart-Home-Nachrichten",
        "Smart-Home-Nachrichten könnten lesbar sein",
        "Über MQTT reden Smart-Home-Geräte miteinander, meist unverschlüsselt.",
        ("Prüfen, ob eine Anmeldung nötig ist.",),
    ),
    "MySQL": (
        "Datenbank",
        "Eine Datenbank ist im Netz erreichbar",
        "Die Datenbank MySQL antwortet auch anderen Geräten.",
        ("Den Zugriff auf die Geräte beschränken, die ihn brauchen.",),
    ),
    "RDP": (
        "Fernsteuerung ist an",
        "Jemand in deinem Netz könnte den Bildschirm steuern",
        "Der Remotedesktop von Windows ist an. Wer Name und Passwort kennt, kann das Gerät bedienen.",
        (
            "Am Gerät die Windows-Einstellungen öffnen und nach „Remotedesktop“ suchen.",
            "Ausschalten, wenn du es nicht brauchst. Sonst ein starkes Passwort setzen.",
            "Diesen Port nie ins Internet freigeben.",
        ),
    ),
    "PostgreSQL": (
        "Datenbank",
        "Eine Datenbank ist im Netz erreichbar",
        "Die Datenbank PostgreSQL antwortet auch anderen Geräten.",
        ("Den Zugriff auf die Geräte beschränken, die ihn brauchen.",),
    ),
    "VNC": (
        "Fernsteuerung ist an",
        "Jemand in deinem Netz könnte den Bildschirm steuern",
        "Auf dem Gerät läuft VNC, ein Programm zum Fernsteuern. Oft ist es nur schwach geschützt.",
        (
            "Am Gerät nachsehen, welches VNC-Programm läuft.",
            "Deinstallieren, wenn du es nicht brauchst. Sonst ein starkes Passwort setzen.",
        ),
    ),
    "Redis": (
        "Datenbank, oft ohne Passwort",
        "Daten könnten für jeden im Netz offen sein",
        "Die Datenbank Redis ist oft ohne Passwort erreichbar. Dann kann man Daten lesen und ändern.",
        ("Den Zugriff nur vom eigenen Gerät erlauben.", "Ein Passwort setzen."),
    ),
    "HTTP-Alt": (
        "Zusätzliche Webseite",
        "Hier ist eine zweite Webseite offen",
        "Auf diesem Port liegt oft eine Verwaltungsseite.",
        ("Die Seite öffnen und nachsehen, wozu sie da ist.", "Das Standardpasswort ändern."),
    ),
    "HTTPS-Alt": (
        "Zusätzliche Webseite, verschlüsselt",
        "Hier ist eine zweite Webseite offen",
        "Auf diesem Port liegt oft eine verschlüsselte Verwaltungsseite.",
        ("Das Standardpasswort ändern, falls noch nicht geschehen.",),
    ),
    "unbekannt": (
        "Unbekanntes Programm",
        "Hier antwortet ein unbekanntes Programm",
        "netzcheck kennt diesen Port nicht und weiß nicht, was dahintersteckt.",
        ("Am Gerät nachsehen, welches Programm läuft.", "Abschalten, wenn du es nicht brauchst."),
    ),
}

KINDS = {
    "router": "Router",
    "printer": "Drucker",
    "tv": "Fernseher",
    "storage": "Speicher",
    "phone": "Handy",
    "tablet": "Tablet",
    "console": "Spielkonsole",
    "speaker": "Lautsprecher",
    "smarthome": "Smart-Home-Gerät",
    "computer": "Computer",
    "unknown": "Unbekanntes Gerät",
}
NAME_HINTS = (
    ("printer", ("drucker", "printer", "epson", "brother", "canon", "officejet", "laserjet")),
    ("router", ("router", "fritz", "gateway", "speedport", "openwrt")),
    ("tv", ("tv", "fernseher", "smarttv", "bravia", "chromecast", "firetv", "appletv")),
    ("storage", ("nas", "diskstation", "synology", "qnap", "speicher")),
    ("tablet", ("ipad", "tablet")),
    ("console", ("playstation", "xbox", "nintendo", "ps4", "ps5")),
    ("speaker", ("sonos", "echo", "homepod", "alexa")),
    ("smarthome", ("shelly", "tasmota", "philips-hue", "hue")),
    ("phone", ("iphone", "android", "galaxy", "pixel", "handy")),
    ("computer", ("pc", "laptop", "notebook", "desktop", "macbook", "imac", "thinkpad")),
)

# Icons: Lucide (https://lucide.dev), ISC License, Copyright (c) Lucide Icons and Contributors.
# Teile davon aus Feather, MIT License, Copyright (c) 2013-2023 Cole Bemis.
ICONS = {
    "router": '<rect width="20" height="8" x="2" y="14" rx="2"/><path d="M6.01 18H6"/><path d="M10.01 18H10"/><path d="M15 10v4"/><path d="M17.84 7.17a4 4 0 0 0-5.66 0"/><path d="M20.66 4.34a8 8 0 0 0-11.31 0"/>',
    "printer": '<path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><path d="M6 9V3a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v6"/><rect x="6" y="14" width="12" height="8" rx="1"/>',
    "tv": '<path d="m17 2-5 5-5-5"/><rect width="20" height="15" x="2" y="7" rx="2"/>',
    "storage": '<path d="M10 16h.01"/><path d="M2.212 11.577a2 2 0 0 0-.212.896V18a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-5.527a2 2 0 0 0-.212-.896L18.55 5.11A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/><path d="M21.946 12.013H2.054"/><path d="M6 16h.01"/>',
    "phone": '<rect x="6" y="2" width="12" height="20" rx="2" ry="2"/><path d="M12 18h.01"/>',
    "computer": '<path d="M18 5a2 2 0 0 1 2 2v8.526a2 2 0 0 0 .212.897l1.068 2.127a1 1 0 0 1-.9 1.45H3.62a1 1 0 0 1-.9-1.45l1.068-2.127A2 2 0 0 0 4 15.526V7a2 2 0 0 1 2-2z"/><path d="M20.054 15.987H3.946"/>',
    "unknown": '<circle cx="12" cy="12" r="10"/><path d="M9 9.5a3 2.5 0 0 1 6 0c0 2-2 2-3 3.5"/><path d="M12 17h.01"/>',
    "tablet": '<rect width="16" height="20" x="4" y="2" rx="2" ry="2"/><line x1="12" x2="12.01" y1="18" y2="18"/>',
    "console": '<line x1="6" x2="10" y1="11" y2="11"/><line x1="8" x2="8" y1="9" y2="13"/><line x1="15" x2="15.01" y1="12" y2="12"/><line x1="18" x2="18.01" y1="10" y2="10"/><path d="M17.32 5H6.68a4 4 0 0 0-3.978 3.59l-.017.152C2.604 9.416 2 14.456 2 16a3 3 0 0 0 3 3c1 0 1.5-.5 2-1l1.414-1.414A2 2 0 0 1 9.828 16h4.344a2 2 0 0 1 1.414.586L17 18c.5.5 1 1 2 1a3 3 0 0 0 3-3c0-1.545-.604-6.584-.685-7.258q-.01-.075-.017-.151A4 4 0 0 0 17.32 5"/>',
    "speaker": '<rect width="16" height="20" x="4" y="2" rx="2"/><path d="M12 6h.01"/><circle cx="12" cy="14" r="4"/><path d="M12 14h.01"/>',
    "smarthome": '<path d="M15 14c.2-1 .7-1.7 1.5-2.5 1-.9 1.5-2.2 1.5-3.5A6 6 0 0 0 6 8c0 1 .2 2.2 1.5 3.5.7.7 1.3 1.5 1.5 2.5"/><path d="M9 18h6"/><path d="M10 22h4"/>',
    "edit": '<path d="M21.174 6.812a1 1 0 0 0-3.986-3.987L3.842 16.174a2 2 0 0 0-.5.83l-1.321 4.352a.5.5 0 0 0 .623.622l4.353-1.32a2 2 0 0 0 .83-.497z"/><path d="m15 5 4 4"/>',
    "back": '<path d="m15 18-6-6 6-6"/>',
    "again": '<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>',
    "more": '<circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/><circle cx="5" cy="12" r="1"/>',
    "net": '<path d="M12 20h.01"/><path d="M2 8.82a15 15 0 0 1 20 0"/><path d="M5 12.859a10 10 0 0 1 14 0"/><path d="M8.5 16.429a5 5 0 0 1 7 0"/>',
}


def esc(value):
    return html.escape(str(value))


def plural(count, one, many):
    return f"{count} {one if count == 1 else many}"


def icon(name):
    return f'<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">{ICONS[name]}</svg>'


def kind_of(name, ports, own=False):
    """Schätzt die Art des Geräts aus Name und offenen Ports."""
    if own:
        return "computer"
    # Der Teil nach dem ersten Punkt gehört meist zum Netz (z. B. "fritz.box"), nicht zum Gerät
    words = re.split(r"[^a-z0-9]+", name.lower().split(".")[0])
    for kind, hints in NAME_HINTS:
        if any(word == hint or (len(hint) > 4 and hint in word) for word in words for hint in hints):
            return kind
    if 631 in ports:
        return "printer"
    if 53 in ports:
        return "router"
    if ports & {3389, 5900}:
        return "computer"
    return "unknown"


def group_devices(results, devices=()):
    """Ordnet jedem Gerät seine offenen Ports zu, das Wichtigste zuerst."""
    by_host = {}
    for r in results:
        by_host.setdefault(r["host"], []).append(r)
    if not devices:
        devices = find_devices([(host, 0) for host in by_host], by_host, {}, names={r["host"]: r["name"] for r in results})
    grouped = []
    for device in devices:
        items = sorted(by_host.get(device["host"], []), key=lambda r: (RISKS.index(r["risk"]), r["port"]))
        kind = device["kind"] or kind_of(device["name"], {r["port"] for r in items}, device["own"])
        title = device["label"] or ("Dieser PC" if device["own"] else device["name"].split(".")[0] or KINDS[kind])
        group = items[0]["risk"] if items else "neu" if device["new"] else "nichts"
        grouped.append({**device, "kind": kind, "chosen": device["kind"], "title": title, "group": group, "items": items})
    grouped.sort(key=lambda d: (GROUP_ORDER.index(d["group"]), ipaddress.IPv4Address(d["host"])))
    return grouped


def text_of(r):
    return TEXTS.get(r["service"], TEXTS["unbekannt"])


def render_device(device, app=False):
    """Die rechte Seite: ein Gerät, zuerst verständlich, Technik zum Aufklappen."""
    host, name, kind, items = device["host"], device["name"], device["kind"], device["items"]
    top, rest = (items[0], items[1:]) if items else (None, [])
    label = f"{esc(KINDS[kind])}, " if device["title"] != KINDS[kind] and not device["own"] else ""
    rename = ""
    if app and not host.startswith("127."):
        rename = (
            f'<button type="button" class="quiet rename" data-act="rename" data-host="{esc(host)}" data-name="{esc(device["label"])}" '
            f'data-kind="{esc(device["chosen"])}">{icon("edit")}Benennen</button>'
        )
    out = [
        f'<section class="device" id="g-{esc(host)}" tabindex="-1">',
        f'<button type="button" class="quiet back">{icon("back")}Alle Geräte</button>',
        f'<p class="which">{icon(kind)}<span>{esc(device["title"])}<small>{label}{esc(host)}</small></span>{rename}</p>',
    ]
    arrived = " Beim letzten Mal war das Gerät noch nicht im Netz." if device["new"] else ""
    if not items:
        out.append(
            f'<h1>Hier ist nichts offen</h1><p class="why">Das Gerät ist im Netz, hat bei den geprüften Ports aber nichts angeboten.{arrived}</p>'
        )
        if device["new"]:
            out.append("<h2>Was du tun kannst</h2><ol><li>Überlegen, ob du das Gerät kennst. Dann gib ihm am besten einen Namen.</li>"
                       "<li>Kennst du es nicht, das WLAN-Passwort am Router ändern.</li></ol>")
    elif top["risk"] == "niedrig":
        out.append('<h1>Sieht unauffällig aus</h1><p class="why">Offen ist nur, was meistens harmlos ist.' + arrived + "</p>")
        rest = items
    else:
        _, headline, what, steps = text_of(top)
        new = arrived or (" Beim letzten Mal war das noch nicht offen." if top["new"] else "")
        out.append(f'<h1>{esc(headline)}</h1><p class="why">{esc(what)}{new}</p><h2>Was du tun kannst</h2>')
        out.append("<ol>" + "".join(f"<li>{esc(step)}</li>" for step in steps) + "</ol>")
    if rest:
        out.append(f'<h2>{"Offen ist" if rest is items else "Außerdem offen"}</h2><div class="folds">')
        for r in rest:
            short, _, what, steps = text_of(r)
            new = ", neu" if r["new"] else ""
            out.append(
                f'<details><summary><span>{esc(short)}</span><small>Port {esc(r["port"])}, Risiko {esc(r["risk"])}{new}</small></summary>'
                f'<p>{esc(what)}</p><p>{esc(" ".join(steps))}</p></details>'
            )
        out.append("</div>")
    rows = "".join(
        f'<tr><td>{esc(r["port"])}</td><td>{esc(r["service"])}</td><td>{esc(r["risk"])}</td>'
        f'<td>{esc(r["banner"] or ("Dienst erkannt" if r["confirmed"] else "nur nach der Portnummer geschätzt"))}</td></tr>'
        for r in sorted(items, key=lambda r: r["port"])
    )
    full = f"<p>Name im Netz: {esc(name)}</p>" if name else ""
    if device["mac"]:
        random = int(device["mac"][:2], 16) & 2
        full += f'<p>MAC-Adresse: {esc(device["mac"])}{" (zufällig vergeben, wie bei vielen Handys)" if random else ""}</p>'
    if not items and not full:
        return "".join(out) + "</section>"
    table = (
        '<div class="scroll"><table><thead><tr><th>Port</th><th>Dienst</th><th>Risiko</th><th>Antwort</th></tr></thead>'
        f"<tbody>{rows}</tbody></table></div>"
    ) if items else ""
    out.append(
        f'<details class="tech"><summary><span>Technische Details</span></summary>{full}{table}</details></section>'
    )
    return "".join(out)


def render_body(results, target, created, closed=(), checked=None, compared=False, devices=(), app=False):
    """Geräteliste links, Erklärung rechts. app=True ergänzt die Knöpfe der Oberfläche."""
    complete = any(device["mac"] for device in devices)
    devices = group_devices(results, devices)
    heading = plural(len(devices), "Gerät", "Geräte") if devices else "Nichts offen"
    tools = ""
    if app:
        tools = (
            f'<button type="button" class="quiet square" data-act="again" aria-label="Neu prüfen" title="Neu prüfen">{icon("again")}</button>'
            f'<details class="menu"><summary class="quiet square" aria-label="Mehr" title="Mehr">{icon("more")}</summary><div>'
            '<button type="button" data-act="html">Report speichern</button>'
            '<button type="button" data-act="json">Stand für später speichern</button>'
            '<button type="button" data-act="compare">Mit früherem Stand vergleichen</button>'
            '<button type="button" data-act="home">Anderes Netz prüfen</button>'
            '<button type="button" data-act="quit">Beenden</button></div></details>'
        )
    out = [f'<div class="result"><nav class="side" aria-label="Geräte"><header><strong>{esc(heading)}</strong><span>{tools}</span></header>']
    last = None
    for device in devices:
        host, group = device["host"], device["group"]
        if group != last:
            last = group
            out.append(f"<h2>{GROUPS[group]}</h2>")
        below = host
        if group in ("hoch", "mittel"):
            known = device["label"] or device["name"] or device["own"]
            below = ("" if known else f"{host}, ") + text_of(device["items"][0])[0]
        new = " (neu)" if (device["new"] and group != "neu") or any(r["new"] for r in device["items"]) else ""
        out.append(
            f'<a class="dev {esc(group)}" href="#g-{esc(host)}">{icon(device["kind"])}<span><b>{esc(device["title"])}</b>'
            f"<small>{esc(below)}{new}</small></span></a>"
        )
    if compared:
        out.append("<h2>Seit dem letzten Mal zu</h2>")
        if closed:
            out.append('<ul class="closed">' + "".join(f"<li>{esc(host)}, Port {esc(port)}</li>" for host, port in closed) + "</ul>")
        else:
            out.append('<p class="closed">Nichts</p>')
    amount = f"{plural(checked[0], 'Adresse', 'Adressen')} mit je {plural(checked[1], 'Port', 'Ports')} geprüft.<br>" if checked else ""
    hint = ""
    if devices and not str(target).startswith("127."):
        hint = "Schlafende Geräte können fehlen.<br>" if complete else "Geräte ohne offene Ports erscheinen hier nicht.<br>"
    out.append(f"<footer>{hint}{amount}{esc(target)}, {esc(created)}</footer></nav><main>")
    if devices:
        out.extend(render_device(device, app) for device in devices)
    else:
        out.append(
            '<section class="device on empty"><h1>Keine offenen Ports gefunden</h1>'
            '<p class="why">Bei den geprüften Adressen und Ports hat nichts geantwortet. Eine Firewall kann offene Ports aber auch verstecken.</p></section>'
        )
    out.append('<p class="note">Das Risiko ist eine grobe Einschätzung nach Dienst, keine Sicherheitsprüfung.</p></main></div>')
    return "".join(out)


CSS = """
* { box-sizing: border-box; margin: 0; }
:root { color-scheme: dark; --bg: #1c1c1e; --side: #242426; --raise: #323235; --line: rgb(255 255 255 / .1);
  --text: #f4f4f5; --soft: #a9a9b0; --dim: #434348; --done: #7b7b83; --warn: #ffb340; --button: #f4f4f5; --button-text: #1c1c1e; }
@media (prefers-color-scheme: light) { :root { color-scheme: light; --bg: #fff; --side: #f4f4f5; --raise: #e4e4e8;
  --line: rgb(0 0 0 / .12); --text: #1c1c1e; --soft: #606067; --dim: #d6d6da; --done: #9a9aa2; --warn: #a85b00; --button: #1c1c1e; --button-text: #fff; } }
body { font: 450 15px/1.5 "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif; color: var(--text); background: var(--bg);
  -webkit-font-smoothing: antialiased; overflow-wrap: anywhere; }
[hidden] { display: none !important; }
button, input { font: inherit; color: inherit; }
button { border: 0; background: none; cursor: pointer; }
a { color: inherit; text-decoration: none; }
summary { cursor: pointer; list-style: none; }
summary::-webkit-details-marker { display: none; }
small { font-size: 13.5px; color: var(--soft); }
.icon { width: 23px; height: 23px; flex: none; fill: none; stroke: currentColor; stroke-width: 1.6; stroke-linecap: round; stroke-linejoin: round; }
:focus-visible { outline: 2px solid var(--text); outline-offset: 2px; }
.device:focus, h1:focus { outline: none; }
.main { background: var(--button); color: var(--button-text); font-weight: 560; padding: 0 22px; min-height: 44px; border-radius: 10px;
  transition: transform .12s ease-out, opacity .12s; }
.main:hover { opacity: .88; }
.main:active { transform: scale(.97); }
.main:disabled { opacity: .5; }
.main.plain { background: var(--raise); color: var(--text); }
.quiet { min-height: 44px; padding: 0 12px; border-radius: 9px; color: var(--soft); display: inline-flex; align-items: center; gap: 8px; font-weight: 500; }
.quiet:hover, .dev:hover { background: var(--raise); color: var(--text); }
.quiet .icon { width: 18px; height: 18px; }
.square { width: 44px; padding: 0; justify-content: center; }

.result { display: grid; grid-template-columns: 330px minmax(0, 1fr); min-height: 100vh; }
.side { background: var(--side); border-right: 1px solid var(--line); padding: 14px 12px; display: flex; flex-direction: column;
  position: sticky; top: 0; height: 100vh; overflow-y: auto; }
.side header { display: flex; justify-content: space-between; align-items: center; min-height: 44px; padding-left: 12px; }
.side header strong { font-weight: 600; font-size: 17px; }
.side header > span { display: flex; }
.side h2 { font-size: 13.5px; font-weight: 500; color: var(--soft); padding: 0 12px; margin: 18px 0 6px; }
.dev { display: flex; align-items: center; gap: 13px; padding: 8px 12px; border-radius: 10px; min-height: 56px; line-height: 1.35; }
.dev b { font-weight: 540; display: block; }
.dev small { display: block; }
.dev.hoch .icon { color: var(--warn); }
.dev[aria-current] { background: var(--raise); }
.closed { padding: 0 12px; list-style: none; color: var(--soft); font-size: 14px; }
.side footer { margin-top: auto; padding: 24px 12px 4px; font-size: 13px; color: var(--soft); }
.menu { position: relative; }
.menu > div { position: absolute; right: 0; top: 48px; z-index: 2; width: 264px; padding: 6px; background: var(--raise); border-radius: 12px;
  box-shadow: 0 0 0 1px var(--line), 0 12px 32px rgb(0 0 0 / .28); }
.menu button { display: block; width: 100%; min-height: 42px; padding: 0 12px; text-align: left; border-radius: 7px; }
.menu button:hover { background: var(--side); }

.result main { padding: 52px 64px 40px; min-width: 0; }
.js .device:not(.on) { display: none; }
.device + .device { margin-top: 72px; }
.back { display: none; }
.which { display: flex; gap: 13px; align-items: center; line-height: 1.35; font-weight: 540; }
.rename { margin-left: 8px; }
.which small { display: block; font-weight: 450; font-variant-numeric: tabular-nums; }
.device h1 { font-size: 32px; line-height: 1.2; letter-spacing: -.022em; font-weight: 580; margin-top: 26px; max-width: 19em; text-wrap: balance; }
.empty h1 { margin-top: 0; }
.why { font-size: 16.5px; line-height: 1.55; color: var(--soft); margin-top: 12px; max-width: 37em; text-wrap: pretty; }
.device h2 { font-size: 16.5px; font-weight: 590; margin: 34px 0 12px; }
ol { padding: 0; list-style: none; counter-reset: step; max-width: 40em; border-bottom: 1px solid var(--line); }
ol li { counter-increment: step; display: grid; grid-template-columns: 30px 1fr; padding: 11px 0; border-top: 1px solid var(--line); }
ol li::before { content: counter(step) "."; color: var(--soft); }
.folds { max-width: 40em; border-bottom: 1px solid var(--line); }
.folds details { border-top: 1px solid var(--line); }
.device summary { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 0 16px; min-height: 48px; }
.device summary span::before { content: ""; display: inline-block; width: 6px; height: 6px; margin: 0 14px 2px 3px; border: solid var(--soft);
  border-width: 0 1.6px 1.6px 0; transform: rotate(-45deg); transition: transform .15s ease-out; }
.device details[open] > summary span::before { transform: rotate(45deg); }
.folds p { padding: 0 0 10px 25px; color: var(--soft); }
.tech { margin-top: 30px; max-width: 46em; color: var(--soft); }
.tech > p { padding-bottom: 8px; }
.scroll { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: 14px; font-variant-numeric: tabular-nums; }
th, td { text-align: left; vertical-align: top; padding: 8px 16px 8px 0; border-top: 1px solid var(--line); font-weight: 450; }
td { color: var(--text); overflow-wrap: anywhere; }
.note { margin-top: 48px; font-size: 13px; color: var(--soft); }

@media (max-width: 760px) {
  .result { display: block; }
  .side { position: static; height: auto; min-height: 100vh; border: 0; background: none; }
  .result main { padding: 8px 20px 32px; }
  .js .result main { display: none; }
  .js .result.open main { display: block; }
  .js .result.open .side { display: none; }
  .js .result.nothing .side { display: flex; min-height: 0; }
  .dev[aria-current]:not(:hover) { background: none; }
  .js .back { display: inline-flex; margin: 0 0 14px -12px; }
  .device h1 { font-size: 27px; }
}
@media (prefers-reduced-motion: reduce) { * { animation: none !important; transition: none !important; } }
@media print {
  :root { --bg: #fff; --side: #fff; --text: #000; --soft: #444; --line: #bbb; --warn: #8a4a00; }
  .result, .js .result main { display: block; }
  .side { position: static; height: auto; min-height: 0; border: 0; overflow: visible; }
  .js .device:not(.on) { display: block; }
  .device { break-inside: avoid; }
  .back, .tech, .rename { display: none !important; }
}
"""

RESULT_JS = """
document.documentElement.classList.add('js');
function initResult(root, host) {
  const links = Array.from(root.querySelectorAll('.dev'));
  const box = root.querySelector('.result');
  const part = link => document.getElementById(link.getAttribute('href').slice(1));
  function show(link) {
    links.forEach(other => {
      if (other === link) other.setAttribute('aria-current', 'true'); else other.removeAttribute('aria-current');
      part(other).classList.toggle('on', other === link);
    });
  }
  links.forEach(link => link.addEventListener('click', event => {
    event.preventDefault();
    show(link);
    box.classList.add('open');
    window.scrollTo(0, 0);
    part(link).focus({ preventScroll: true });
  }));
  root.querySelectorAll('.back').forEach(button => button.addEventListener('click', () => {
    box.classList.remove('open');
    links.find(link => link.hasAttribute('aria-current')).focus();
  }));
  if (links.length) show(links.find(link => link.getAttribute('href') === '#g-' + host) || links[0]); else box.classList.add('open', 'nothing');
}
"""


def csp_hash(text):
    digest = base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii")
    return f"'sha256-{digest}'"


def document(title, body, script, css, head=""):
    """Eine vollständige Seite mit eingebettetem CSS und Skript."""
    return (
        '<!DOCTYPE html>\n<html lang="de">\n<head>\n<meta charset="utf-8">\n'
        f"{head}"
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{esc(title)}</title>\n<style>{css}</style>\n</head>\n<body>\n"
        f"{body}\n<script>{script}</script>\n</body>\n</html>\n"
    )


def render_html(results, target, created, closed=(), checked=None, compared=False, devices=()):
    """Baut den Report als eigenständige HTML-Seite."""
    script = RESULT_JS + "initResult(document);\n"
    policy = (
        f"default-src 'none'; style-src {csp_hash(CSS)}; script-src {csp_hash(script)}; "
        "base-uri 'none'; form-action 'none'"
    )
    body = render_body(results, target, created, closed, checked, compared, devices)
    head = f'<meta http-equiv="Content-Security-Policy" content="{policy}">\n'
    return document(f"netzcheck Report für {target}", body, script, CSS, head)


APP_CSS = CSS + """
.screen { min-height: 100vh; max-width: 1200px; margin: 0 auto; padding: 72px 64px; display: flex; flex-direction: column; justify-content: center; }
.screen h1 { font-size: 34px; line-height: 1.2; font-weight: 580; letter-spacing: -.022em; }
.lead { font-size: 17px; color: var(--soft); margin-top: 8px; max-width: 42em; text-wrap: pretty; min-height: 3em; }
.field { display: grid; grid-template-columns: repeat(var(--cols, 32), 1fr); margin: 30px -10px 40px; justify-items: center; align-items: center; }
.field i { width: 7px; height: 7px; margin: 10px 0; border-radius: 50%; background: var(--dim); position: relative; transition: background-color .5s ease-out; }
.field.dense i { width: 4px; height: 4px; margin: 5px 0; }
.field i.done { background: var(--done); }
.field i.front { background: var(--text); transition: none; }
.field i.hit { background: none; }
.field .icon { position: absolute; left: 50%; top: 50%; width: 22px; height: 22px; margin: -11px 0 0 -11px; background: var(--bg); animation: appear .35s cubic-bezier(.2, 1.4, .4, 1); }
.field .bad .icon { color: var(--warn); }
@keyframes appear { from { transform: scale(0); } }
.bar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; min-height: 44px; }
.bar .end { margin-left: auto; }
.num { color: var(--soft); font-variant-numeric: tabular-nums; }
.rule { margin-top: 22px; font-size: 13.5px; color: var(--soft); }
.quit { position: absolute; top: 14px; right: 14px; }
.toast { position: fixed; z-index: 5; left: 50%; bottom: 24px; transform: translateX(-50%); width: max-content; max-width: calc(100vw - 32px);
  background: var(--button); color: var(--button-text); padding: 13px 18px; border-radius: 11px; font-weight: 500; }
dialog { margin: auto; width: min(460px, calc(100vw - 32px)); max-height: calc(100vh - 32px); border: 0; border-radius: 16px; padding: 26px; color: var(--text); background: var(--side);
  box-shadow: 0 0 0 1px var(--line), 0 24px 64px rgb(0 0 0 / .35); }
dialog::backdrop { background: rgb(0 0 0 / .45); }
dialog h2 { font-size: 20px; font-weight: 590; letter-spacing: -.01em; }
fieldset { border: 0; padding: 0; margin: 20px 0 0; min-width: 0; }
legend { padding: 0; font-weight: 560; margin-bottom: 4px; }
.choice { display: flex; gap: 11px; align-items: center; min-height: 44px; cursor: pointer; line-height: 1.35; }
.choice small { display: block; }
.choice input { width: 18px; height: 18px; margin: 0; flex: none; accent-color: var(--text); }
.text { width: 100%; min-height: 44px; padding: 0 12px; margin-top: 4px; border: 1px solid var(--line); border-radius: 9px; background: var(--bg); }
.text::placeholder { color: var(--soft); opacity: 1; }
.pair { display: flex; gap: 8px; margin-top: 24px; }
dialog .pair .main { margin: 0; flex: 1; }
select { font: inherit; color: inherit; }
.field-label { display: block; margin-top: 18px; font-weight: 560; }
dialog .done { position: sticky; bottom: -26px; margin: 12px -26px -26px; padding: 14px 26px 26px; background: var(--side); }
.done .main { width: 100%; }
@media (max-width: 760px) {
  .screen { padding: 72px 20px 32px; }
  .screen h1 { font-size: 29px; }
  .field { margin: 22px -4px 30px; }
  .field i { margin: 6px 0; }
}
"""

APP_JS = "'use strict';" + RESULT_JS + r"""
const $ = id => document.getElementById(id);
const fromUrl = location.hash.slice(1);
if (/^[\w-]{20,}$/.test(fromUrl)) sessionStorage.setItem('token', fromUrl);
if (location.hash) history.replaceState(null, '', '/');
const token = sessionStorage.getItem('token') || '';
const calm = matchMedia('(prefers-reduced-motion: reduce)');
let home = '', timer = 0, toastTimer = 0, run = 0, seen = 0, gone = false;
let dots = [], goal = 0, shown = 0, moving = false, finished = null;
const devices = new Map();

function toast(message, stay) {
  clearTimeout(toastTimer);
  $('toast').textContent = message;
  $('toast').hidden = !message;
  if (message && !stay) toastTimer = setTimeout(() => { $('toast').hidden = true; }, 6000);
}

async function api(path, data) {
  let response;
  try {
    response = await fetch('/api/' + path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Netzcheck-Token': token },
      body: JSON.stringify(data || {})
    });
  } catch (error) {
    throw new Error('Keine Verbindung. Läuft netzcheck im Terminal noch?');
  }
  const answer = await response.json();
  if (!response.ok) throw new Error(answer.error);
  return answer;
}

function screen(name) {
  ['scan', 'output', 'bye'].forEach(id => { $(id).hidden = id !== name; });
  $('quit').hidden = name !== 'scan';
  window.scrollTo(0, 0);
}

function mode(name) {
  ['go', 'options', 'rule'].forEach(id => { $(id).hidden = name !== 'start'; });
  $('cancel').hidden = name !== 'run';
  $('count').hidden = name === 'start';
  $('back').hidden = name !== 'stopped';
}

/* Das Punktefeld: ein Punkt pro Adresse, bei wenigen Adressen Punkte für die Ports. */
function build(amount) {
  const narrow = matchMedia('(max-width: 760px)').matches;
  const dense = amount > 256;
  $('field').style.setProperty('--cols', (dense ? 64 : 32) / (narrow ? 2 : 1));
  $('field').classList.toggle('dense', dense);
  dots = Array.from({ length: amount }, () => document.createElement('i'));
  $('field').replaceChildren(...dots);
  goal = shown = 0;
  finished = null;
  devices.clear();
}

function paint() {
  const edge = Math.round(shown);
  dots.forEach((dot, i) => {
    dot.classList.toggle('done', i < edge);
    dot.classList.toggle('front', i < edge && i >= edge - 7 && edge < dots.length);
  });
  devices.forEach(device => {
    const dot = dots[device.index];
    if (!dot || device.index >= edge) return;
    if (device.drawn !== device.kind) {
      dot.replaceChildren($('i-' + device.kind).content.firstElementChild.cloneNode(true));
      device.drawn = device.kind;
    }
    dot.classList.add('hit');
    dot.classList.toggle('bad', device.risk === 'hoch');
  });
}

function step() {
  if (calm.matches || document.hidden) shown = goal;
  else shown = Math.min(goal, shown + Math.max((goal - shown) * .09, .5));
  paint();
  if (shown < goal) { requestAnimationFrame(step); return; }
  moving = false;
  if (finished) { const next = finished; finished = null; setTimeout(next, calm.matches ? 0 : 350); }
}

function move(target) {
  goal = Math.max(goal, target);
  if (moving) return;
  moving = true;
  if (document.hidden) step(); else requestAnimationFrame(step);
}

function describe(state) {
  const bad = Array.from(devices.values()).filter(device => device.risk === 'hoch').length;
  const byHost = state.hosts >= 8;
  const amount = devices.size;
  $('title').textContent = !byHost ? state.target + ' wird geprüft'
    : amount ? amount + (amount === 1 ? ' Gerät gefunden' : ' Geräte gefunden') : 'Noch nichts gefunden';
  $('lead').textContent = state.phase === 'cancelling' ? 'Wird abgebrochen.'
    : state.phase === 'details' ? 'Alles durchgesehen. Jetzt noch Namen und Dienste.'
    : bad ? (bad === 1 ? 'Eines davon solltest du dir gleich ansehen.' : bad + ' davon solltest du dir gleich ansehen.')
    : byHost ? 'Jeder Punkt ist eine Adresse. Wo ein Gerät ist, erscheint ein Symbol.'
    : 'Die Punkte stehen für die geprüften Ports.';
  const done = byHost ? Math.floor(state.done / state.ports) : state.done;
  $('count').textContent = done + ' von ' + (byHost ? state.hosts + ' Adressen' : state.total + ' Ports');
}

async function poll() {
  clearTimeout(timer);
  let state;
  try {
    state = await api('status', { after: seen });
  } catch (error) {
    if (!gone) toast(error.message, true);
    return;
  }
  if (state.number !== run) {
    run = state.number;
    build(state.hosts >= 8 ? state.hosts : Math.min(state.total, 256));
    if (seen) { seen = 0; return poll(); }
  }
  state.found.forEach(([host, index, kind, risk]) => {
    const device = devices.get(host) || { index: state.hosts < 8 ? -1 : index, risk };
    device.kind = kind;
    if (risk === 'hoch') device.risk = risk;
    devices.set(host, device);
  });
  state.quiet.forEach(([host, index, kind]) => {
    if (state.hosts >= 8 && !devices.has(host)) devices.set(host, { index, kind, risk: '' });
  });
  seen += state.found.length;
  describe(state);
  if (state.phase === 'error') { toast(state.error, true); return start(); }
  if (state.phase === 'cancelled') {
    $('title').textContent = 'Abgebrochen';
    $('lead').textContent = 'Der Rest wurde nicht geprüft, deshalb gibt es kein Ergebnis.';
    mode('stopped');
    $('back').focus();
    return;
  }
  if (state.phase === 'done') { finished = showResult; return move(dots.length); }
  move(state.done / state.total * dots.length);
  timer = setTimeout(poll, 250);
}

function fill(html, host) {
  const page = new DOMParser().parseFromString(html, 'text/html');
  $('output').replaceChildren(...page.body.childNodes);
  initResult($('output'), host);
}

async function showResult() {
  try {
    fill((await api('result')).html);
    screen('output');
  } catch (error) { toast(error.message, true); }
}

function choice() {
  const form = new FormData($('form'));
  const where = form.get('where');
  return {
    target: where === 'other' ? $('other').value.trim() : where === 'self' ? '127.0.0.1' : home,
    ports: form.get('ports'), custom: $('custom').value,
    details: form.has('details'), slow: form.has('slow')
  };
}

function start() {
  clearTimeout(timer);
  const where = new FormData($('form')).get('where');
  const target = choice().target;
  $('title').textContent = where === 'home' ? 'Heimnetz prüfen' : where === 'self' ? 'Diesen PC prüfen' : (target || 'Netz') + ' prüfen';
  $('lead').textContent = 'netzcheck sieht nach, welche Geräte in deinem Netz sind und ob bei einem etwas offen steht.';
  $('where').textContent = target || 'Netz wählen';
  build(254);
  mode('start');
  screen('scan');
}

async function begin() {
  toast('');
  $('go').disabled = true;
  try {
    await api('start', choice());
    seen = 0;
    run = -1;
    mode('run');
    $('title').textContent = 'Noch nichts gefunden';
    $('count').textContent = '';
    screen('scan');
    $('title').focus();
    poll();
  } catch (error) { toast(error.message, true); }
  $('go').disabled = false;
}

async function save(format) {
  try {
    const file = await api('export', { format });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([file.content], { type: format === 'json' ? 'application/json' : 'text/html' }));
    link.download = file.name;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    toast('Gespeichert: ' + file.name);
  } catch (error) { toast(error.message, true); }
}

async function quit() {
  try {
    await api('quit');
    gone = true;
    clearTimeout(timer);
    sessionStorage.removeItem('token');
    toast('');
    screen('bye');
  } catch (error) { toast(error.message, true); }
}

let renaming = '';
function rename(button) {
  renaming = button.dataset.host;
  $('nameText').value = button.dataset.name;
  $('nameKind').value = button.dataset.kind;
  $('nameDialog').returnValue = '';
  $('nameDialog').showModal();
  $('nameText').select();
}
$('nameDialog').addEventListener('close', async () => {
  if ($('nameDialog').returnValue !== 'save') return;
  try {
    const answer = await api('name', { host: renaming, name: $('nameText').value, kind: $('nameKind').value });
    fill(answer.html, renaming);
    document.querySelector('.result').classList.add('open');
  } catch (error) { toast(error.message, true); }
});
$('nameCancel').addEventListener('click', () => $('nameDialog').close());

const actions = {
  again: () => begin(), home: () => start(), quit, rename,
  html: () => save('html'), json: () => save('json'), compare: () => $('compare').click()
};
document.addEventListener('click', event => {
  const button = event.target.closest('[data-act]');
  const menu = document.querySelector('.menu[open]');
  if (menu && (button || !menu.contains(event.target))) menu.open = false;
  if (button) actions[button.dataset.act](button);
});
document.addEventListener('keydown', event => {
  const menu = document.querySelector('.menu[open]');
  if (event.key === 'Escape' && menu) { menu.open = false; menu.querySelector('summary').focus(); }
});

$('go').addEventListener('click', begin);
$('cancel').addEventListener('click', () => api('cancel').catch(error => toast(error.message, true)));
$('back').addEventListener('click', start);
$('options').addEventListener('click', () => $('dialog').showModal());
$('dialog').addEventListener('close', () => { toast(''); start(); });
$('dialog').addEventListener('click', event => { if (event.target === $('dialog')) $('dialog').close(); });
[['other', 'whereOther'], ['custom', 'portsCustom']].forEach(([field, radio]) => {
  $(field).addEventListener('focus', () => { $(radio).checked = true; });
});
$('compare').addEventListener('change', async event => {
  const file = event.target.files[0];
  if (!file) return;
  if (file.size > 1500000) { event.target.value = ''; return toast('Die Datei ist zu groß für einen gespeicherten Stand.'); }
  try {
    fill((await api('compare', { report: await file.text() })).html);
    toast('Verglichen mit ' + file.name);
  } catch (error) { toast(error.message, true); }
  event.target.value = '';
});

(async () => {
  if (!token) { start(); return toast('Öffne die Adresse, die im Terminal steht. Nur dort ist der Zugangsschlüssel dabei.', true); }
  try {
    const info = await api('info');
    home = info.network || '';
    $('homeNet').textContent = home;
    if (!home) { $('homeChoice').hidden = true; $('whereSelf').checked = true; }
    start();
    if (info.phase === 'done') showResult();
    else if (['scan', 'details', 'cancelling'].includes(info.phase)) { run = -1; mode('run'); poll(); }
  } catch (error) { start(); toast(error.message, true); }
})();
"""


def app_page(known_ports):
    """Die eine Seite der Oberfläche. Sie enthält noch keine Daten und keinen Schlüssel."""
    icons = "".join(f'<template id="i-{kind}">{icon(kind)}</template>' for kind in KINDS)
    options = "".join(f'<option value="{kind}">{esc(label)}</option>' for kind, label in KINDS.items() if kind != "unknown")
    body = f"""<button type="button" class="quiet quit" id="quit" data-act="quit">Beenden</button>
<section class="screen" id="scan">
<noscript><p>Für die Oberfläche brauchst du JavaScript. Ohne geht es im Terminal: python netzcheck.py 127.0.0.1</p></noscript>
<h1 id="title" tabindex="-1">Heimnetz prüfen</h1><p class="lead" id="lead" aria-live="polite"></p>
<div class="field" id="field" aria-hidden="true"></div>
<div class="bar"><button type="button" class="main" id="go">Prüfen</button>
<button type="button" class="quiet" id="options">{icon("net")}<span id="where"></span><span>ändern</span></button>
<button type="button" class="main plain" id="cancel" hidden>Abbrechen</button>
<button type="button" class="main" id="back" hidden>Zurück</button>
<span class="num end" id="count" hidden></span></div>
<p class="rule" id="rule">Prüfe nur Netze, die dir gehören oder für die du eine Erlaubnis hast.</p>
</section>
<div id="output" hidden></div>
<section class="screen" id="bye" hidden><h1>netzcheck ist beendet</h1><p class="lead">Du kannst diesen Tab schließen.</p></section>
<div class="toast" id="toast" role="alert" hidden></div>
<input type="file" id="compare" accept=".json,application/json" aria-label="Gespeicherter Stand" hidden>
<dialog id="dialog" aria-labelledby="dialogTitle"><form method="dialog" id="form"><h2 id="dialogTitle">Was soll geprüft werden?</h2>
<fieldset><legend>Netz</legend>
<label class="choice" id="homeChoice"><input type="radio" name="where" value="home" checked><span>Mein Heimnetz<small id="homeNet"></small></span></label>
<label class="choice"><input type="radio" name="where" value="self" id="whereSelf"><span>Nur dieser PC</span></label>
<label class="choice"><input type="radio" name="where" value="other" id="whereOther"><span>Anderes Netz oder Gerät</span></label>
<input class="text" id="other" aria-label="Private Adresse oder Netz" placeholder="192.168.1.0/24" autocomplete="off" spellcheck="false"></fieldset>
<fieldset><legend>Ports</legend>
<label class="choice"><input type="radio" name="ports" value="known" checked><span>Die {known_ports} wichtigsten<small>Geht schnell und reicht meistens</small></span></label>
<label class="choice"><input type="radio" name="ports" value="extended"><span>Gründlich<small>Zusätzlich alle von 1 bis 1024, dauert viel länger</small></span></label>
<label class="choice"><input type="radio" name="ports" value="custom" id="portsCustom"><span>Eigene Auswahl</span></label>
<input class="text" id="custom" aria-label="Eigene Ports" placeholder="22,80,8000-8010" autocomplete="off" spellcheck="false"></fieldset>
<fieldset><legend>Genauigkeit</legend>
<label class="choice"><input type="checkbox" name="details" checked><span>Namen und Dienste erkennen</span></label>
<label class="choice"><input type="checkbox" name="slow"><span>Länger auf Antwort warten<small>Hilft bei langsamem WLAN</small></span></label></fieldset>
<div class="done"><button class="main">Fertig</button></div></form></dialog>
<dialog id="nameDialog" aria-labelledby="nameTitle"><form method="dialog"><h2 id="nameTitle">Gerät benennen</h2>
<label class="field-label" for="nameText">Name</label>
<input class="text" id="nameText" maxlength="{MAX_NAME}" placeholder="Mamas Handy" autocomplete="off">
<label class="field-label" for="nameKind">Art</label>
<select class="text" id="nameKind"><option value="">Automatisch erkennen</option>{options}</select>
<div class="pair"><button class="main" value="save">Speichern</button><button type="button" class="main plain" id="nameCancel">Abbrechen</button></div></form></dialog>
{icons}"""
    return document("netzcheck", body, APP_JS, APP_CSS, '<link rel="icon" href="data:,">\n')


APP_POLICY = (
    f"default-src 'none'; style-src {csp_hash(APP_CSS)}; script-src {csp_hash(APP_JS)}; "
    "img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


# ----------------------------------------------------------------------------
# Oberfläche im Browser: ein kleiner Webserver, nur auf diesem PC erreichbar
#
# Schutz gegen fremde Webseiten und andere Programme:
# - lauscht nur auf 127.0.0.1
# - prüft den Host-Header (gegen DNS-Rebinding)
# - jede Anfrage mit Daten braucht POST und ein neues Zufalls-Token
# - begrenzte Anfragegröße, strenge Content-Security-Policy
# ----------------------------------------------------------------------------

MAX_BODY = 2_000_000
TIMEOUTS = {False: 0.5, True: 1.5}
RUNNING = ("scan", "details", "cancelling")


def own_network():
    """Schlägt das eigene /24 vor."""
    ip = own_ip()
    return str(ipaddress.IPv4Network(f"{ip}/24", strict=False)) if ip else None


class ApiError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


class Job:
    """Der Stand der einen Prüfung, die es gerade gibt."""

    def __init__(self):
        self.lock = threading.Lock()
        self.cancel = threading.Event()
        self.thread = None
        self.number = 0
        self.phase = "idle"
        self.done = self.total = 0
        self.found, self.results, self.closed = [], [], []
        self.hosts, self.ports = [], []
        self.target = self.created = self.error = ""
        self.compared = False
        self.index, self.open_ports = {}, {}
        self.macs, self.labels, self.devices, self.own = {}, {}, [], None
        self.previous = None

    def start(self, options):
        target = options.get("target")
        choice = options.get("ports", "known")
        if not isinstance(target, str) or not target.strip():
            raise ApiError("Gib ein Netz oder eine Adresse an, zum Beispiel 192.168.0.0/24")
        target = target.strip()
        try:
            hosts = parse_target(target)
            if choice == "custom":
                custom = options.get("custom")
                if not isinstance(custom, str) or len(custom) > 2000:
                    raise ValueError("Gib die Ports an, zum Beispiel 22,80,8000-8010")
                ports = parse_ports(custom)
            elif choice == "extended":
                ports = sorted(set(KNOWN_PORTS) | set(range(1, 1025)))
            elif choice == "known":
                ports = sorted(KNOWN_PORTS)
            else:
                raise ValueError("Unbekannte Port-Auswahl")
            timeout = TIMEOUTS[options.get("slow") is True]
            check_limits(hosts, ports, timeout)
        except ValueError as error:
            raise ApiError(str(error)) from None

        with self.lock:
            if self.phase in RUNNING:
                raise ApiError("Es läuft schon eine Prüfung", 409)
            # Dasselbe noch einmal geprüft: automatisch mit dem Durchlauf davor vergleichen
            self.previous = None
            if self.phase == "done" and (self.hosts, self.ports) == (hosts, ports):
                self.previous = {
                    "hosts": set(hosts), "ports": set(ports),
                    "open": {(r["host"], r["port"]) for r in self.results},
                    "seen": {device_key(device) for device in self.devices},
                }
            self.number += 1
            self.cancel = threading.Event()
            self.phase = "scan"
            self.target, self.hosts, self.ports = target, hosts, ports
            self.done, self.total = 0, len(hosts) * len(ports)
            self.found, self.results, self.closed = [], [], []
            self.error, self.compared = "", False
            self.index = {host: i for i, host in enumerate(hosts)}
            self.open_ports, self.macs, self.devices = {}, {}, []
            self.own = own_ip()
            try:
                self.labels = load_labels()
            except ValueError:
                self.labels = {}
            details = options.get("details") is not False
            self.thread = threading.Thread(target=self.work, args=(timeout, details), daemon=True)
            self.thread.start()

    def work(self, timeout, details):
        cancel = self.cancel

        looked = [0.0]

        def look_around():
            """Merkt sich laufend, wer im Netz ist, weil Geräte aus der Nachbarliste wieder verschwinden."""
            macs = {host: mac for host, mac in neighbors().items() if host in self.index}
            with self.lock:
                self.macs.update(macs)

        def progress(done, total):
            if cancel.is_set():  # nach dem Abbrechen wird nichts mehr geprüft
                return
            self.done = done
            if total > 1 and time.monotonic() - looked[0] > 1.5:
                look_around()
                looked[0] = time.monotonic()

        def on_open(job):
            with self.lock:
                self.found.append(job)
                self.open_ports.setdefault(job[0], set()).add(job[1])

        try:
            found = scan(
                self.hosts, self.ports, timeout, progress=progress, on_open=on_open, cancel=cancel
            )
            results = []
            if not cancel.is_set():
                with self.lock:
                    if not cancel.is_set():
                        self.phase = "details"
                look_around()
                hosts = [device["host"] for device in find_devices(found, self.hosts, self.macs, self.own)]
                names = get_names(hosts) if details else {}
                results = add_details(found, timeout, details, names)
                devices = find_devices(found, self.hosts, self.macs, self.own, names)
            with self.lock:
                if cancel.is_set():
                    self.phase = "cancelled"
                else:
                    self.results, self.devices = results, devices
                    if self.previous:
                        self.closed = compare(results, self.hosts, self.ports, self.previous)
                        mark_new_devices(devices, self.previous)
                        self.compared = True
                    self.created = datetime.now().strftime("%d.%m.%Y %H:%M")
                    self.phase = "done"
        except Exception as error:  # die Oberfläche soll nie ewig auf "läuft" stehen
            with self.lock:
                self.error = f"Die Prüfung ist fehlgeschlagen: {error}"
                self.phase = "error"

    def stop(self):
        with self.lock:
            if self.phase in RUNNING:
                self.cancel.set()
                self.phase = "cancelling"

    def live_kind(self, host):
        chosen = self.labels.get(self.macs.get(host) or host, {}).get("kind")
        return chosen or kind_of("", self.open_ports.get(host, set()), host == self.own or host.startswith("127."))

    def rename(self, host, name, kind):
        if not isinstance(name, str) or not isinstance(kind, str) or (kind and kind not in KINDS):
            raise ApiError("Ungültiger Name")
        name = " ".join("".join(char if char.isprintable() else " " for char in name).split())[:MAX_NAME]
        with self.lock:
            self.finished()
            device = next((device for device in self.devices if device["host"] == host), None)
            if device is None:
                raise ApiError("Das Gerät gibt es in diesem Ergebnis nicht", 404)
            try:
                save_label(device_key(device), name, kind)
            except (OSError, ValueError) as error:
                raise ApiError(f"Der Name konnte nicht gespeichert werden. {error}", 500) from None

    def status(self, after):
        with self.lock:
            entries = []
            for host, port in self.found[after:]:
                risk = KNOWN_PORTS.get(port, UNKNOWN)[1]
                entries.append([host, self.index[host], self.live_kind(host), risk])
            quiet = [host for host in {*self.macs, self.own} if host in self.index and host not in self.open_ports]
            return {
                "quiet": [[host, self.index[host], self.live_kind(host)] for host in quiet],
                "number": self.number,
                "phase": self.phase,
                "target": self.target,
                "done": self.done,
                "total": self.total,
                "hosts": len(self.hosts),
                "ports": len(self.ports),
                "found": entries,
                "error": self.error,
            }

    def finished(self):
        if self.phase != "done":
            raise ApiError("Es gibt noch kein Ergebnis", 409)

    def body(self):
        with self.lock:
            self.finished()
            checked = (len(self.hosts), len(self.ports))
            apply_labels(self.devices)
            return render_body(
                self.results, self.target, self.created, self.closed, checked, self.compared, self.devices, app=True
            )

    def compare(self, text):
        if not isinstance(text, str):
            raise ApiError("Keine Datei erhalten")
        try:
            old = parse_report(text, "Die Datei")
        except ValueError as error:
            raise ApiError(str(error)) from None
        with self.lock:
            self.finished()
            if not old["hosts"] & set(self.hosts) or not old["ports"] & set(self.ports):
                raise ApiError("Der alte Report hat keine gemeinsamen Adressen und Ports mit dieser Prüfung")
            self.closed = compare(self.results, self.hosts, self.ports, old)
            mark_new_devices(self.devices, old)
            self.compared = True

    def export(self, kind):
        with self.lock:
            self.finished()
            stamp = datetime.now().strftime("%Y-%m-%d-%H%M")
            if kind == "json":
                content = report_json(self.results, self.target, self.created, self.ports, self.devices)
            elif kind == "html":
                checked = (len(self.hosts), len(self.ports))
                content = render_html(
                    self.results, self.target, self.created, self.closed, checked, self.compared, self.devices
                )
            else:
                raise ApiError("Unbekanntes Format")
            return {"name": f"netzcheck-{stamp}.{kind}", "content": content}


class Handler(BaseHTTPRequestHandler):
    timeout = 15  # hängende Verbindungen nicht ewig offen halten
    server_version = "netzcheck"
    sys_version = ""

    def log_message(self, *args):
        pass

    def reply(self, status, content, kind="application/json"):
        if kind == "application/json":
            content = json.dumps(content, ensure_ascii=False)
        data = content.encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", APP_POLICY)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def local_request(self):
        """Nur Anfragen, die wirklich an 127.0.0.1 oder localhost gerichtet sind."""
        allowed = [f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"]
        hosts = self.headers.get_all("Host") or []
        origin = self.headers.get("Origin")
        return (
            len(hosts) == 1
            and hosts[0].lower() in allowed
            and (origin is None or origin.lower() in [f"http://{host}" for host in allowed])
        )

    def do_GET(self):
        if not self.local_request():
            self.reply(403, {"error": "Zugriff verweigert"})
        elif self.path == "/":
            self.reply(200, self.server.page, "text/html")
        elif self.path.startswith("/api/"):
            self.reply(405, {"error": "Nur POST ist erlaubt"})
        else:
            self.reply(404, {"error": "Nicht gefunden"})

    def read_json(self):
        length = self.headers.get("Content-Length", "")
        if not (length.isascii() and length.isdigit()):
            raise ApiError("Länge der Anfrage fehlt", 411)
        if int(length) > MAX_BODY:
            raise ApiError("Anfrage zu groß", 413)
        if self.headers.get_content_type() != "application/json":
            raise ApiError("Nur JSON ist erlaubt", 415)
        try:
            data = json.loads(self.rfile.read(int(length)).decode("utf-8"))
        except (ValueError, RecursionError):
            raise ApiError("Ungültige Anfrage") from None
        if not isinstance(data, dict):
            raise ApiError("Ungültige Anfrage")
        return data

    def do_POST(self):
        try:
            if not self.local_request():
                raise ApiError("Zugriff verweigert", 403)
            token = self.headers.get("X-Netzcheck-Token", "")
            if not hmac.compare_digest(token.encode("utf-8", "replace"), self.server.token.encode("ascii")):
                raise ApiError("Zugang abgelaufen. Öffne die Adresse, die im Terminal steht.", 403)
            answer = self.route(self.read_json())
        except ApiError as error:
            self.close_connection = True
            self.reply(error.status, {"error": str(error)})
            return
        self.reply(200, answer)
        if self.path == "/api/quit":
            threading.Thread(target=self.server.shutdown, daemon=True).start()

    def route(self, data):
        job = self.server.job
        if self.path == "/api/info":
            return {"network": own_network(), "phase": job.phase, "number": job.number}
        if self.path == "/api/start":
            job.start(data)
        elif self.path == "/api/status":
            after = data.get("after")
            return job.status(after if type(after) is int and after >= 0 else 0)
        elif self.path == "/api/cancel":
            job.stop()
        elif self.path == "/api/result":
            return {"html": job.body()}
        elif self.path == "/api/compare":
            job.compare(data.get("report"))
            return {"html": job.body()}
        elif self.path == "/api/name":
            job.rename(data.get("host"), data.get("name"), data.get("kind"))
            return {"html": job.body()}
        elif self.path == "/api/export":
            return job.export(data.get("format"))
        elif self.path == "/api/quit":
            job.stop()
        else:
            raise ApiError("Nicht gefunden", 404)
        return {"ok": True}


def create_server(port=0):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    server.token = secrets.token_urlsafe(32)
    server.job = Job()
    server.page = app_page(len(KNOWN_PORTS))
    return server


def run_app(port=0, open_browser=webbrowser.open):
    """Startet die Oberfläche und läuft bis "Beenden" oder Strg+C."""
    try:
        server = create_server(port)
    except OSError as error:
        print(f"Die Oberfläche konnte nicht gestartet werden: {error}")
        return 1
    url = f"http://127.0.0.1:{server.server_port}/#{server.token}"
    print("netzcheck läuft. Falls sich kein Browser öffnet, öffne diese Adresse:")
    print(f"  {url}")
    print("Beenden mit Strg+C oder dem Knopf „Beenden“.", flush=True)
    threading.Thread(target=open_browser, args=(url,), daemon=True).start()
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        print()
    finally:
        server.job.stop()
        server.server_close()
    print("netzcheck beendet.")
    return 0


# ----------------------------------------------------------------------------
# Kommandozeile
# ----------------------------------------------------------------------------

def print_results(results, closed, compared, devices=()):
    """Gibt die Ergebnisse im Terminal aus."""
    for r in results:
        device = f"{r['host']} ({r['name']})" if r["name"] else r["host"]
        mark = " NEU" if r["new"] else ""
        print(f"[{r['risk']}]{mark} {device}  Port {r['port']}  {r['service']}")
        if r["banner"]:
            print(f"    Meldet sich als: {r['banner']}")
        print(f"    {r['note']}")
    quiet = [device for device in group_devices(results, devices) if not device["items"]]
    if quiet:
        print("\nIm Netz, aber nichts offen:")
        for device in quiet:
            print(f"    {device['host']:<15}  {device['title']}{' (neu)' if device['new'] else ''}")
    counts = ", ".join(f"{sum(r['risk'] == risk for r in results)} {risk}" for risk in RISKS)
    print(f"\nFertig, offene Ports: {len(results)} (Risiko: {counts})")
    if compared:
        print(f"Vergleich: {sum(r['new'] for r in results)} neu offen, {len(closed)} geschlossen")
        for host, port in closed:
            print(f"    Geschlossen: {host}  Port {port}")


def check_limits(hosts, ports, timeout):
    """Die Sicherheitsgrenzen, für Kommandozeile und Oberfläche gleich."""
    if len(hosts) * len(ports) > MAX_CHECKS:
        raise ValueError(f"Zu viele Prüfungen, maximal {MAX_CHECKS}. Weniger Adressen oder Ports angeben")
    if not 0 < timeout <= 60:
        raise ValueError("Timeout muss zwischen 0 und 60 Sekunden liegen")


def mark_new_devices(devices, old):
    """Markiert Geräte, die beim letzten Mal nicht da waren. Ältere Reports kennen keine Geräte."""
    for device in devices:
        device["new"] = (
            old["seen"] is not None and device["host"] in old["hosts"] and device_key(device) not in old["seen"]
        )


def report_json(results, target, created, ports, devices=()):
    data = {"target": target, "created": created, "ports": ports, "results": results, "devices": list(devices)}
    return json.dumps(data, ensure_ascii=False, indent=2)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        return run_app()

    parser = argparse.ArgumentParser(
        description="Findet offene TCP-Ports im eigenen Netzwerk.",
        epilog="Ohne Angaben startet die Oberfläche im Browser.",
    )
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
    try:
        check_limits(hosts, ports, args.timeout)
    except ValueError as error:
        parser.error(str(error))
    if args.output and args.output.suffix.lower() not in (".html", ".json"):
        parser.error("Report muss auf .html oder .json enden")

    print(f"Prüfe {len(hosts)} Adresse(n) mit je {len(ports)} Port(s) ...")
    progress = show_progress if sys.stderr.isatty() else None
    found = scan(hosts, ports, args.timeout, progress=progress)
    macs, own = neighbors(), own_ip()
    names = {} if args.fast else get_names([device["host"] for device in find_devices(found, hosts, macs, own)])
    results = add_details(found, args.timeout, not args.fast, names)
    devices = find_devices(found, hosts, macs, own, names)
    apply_labels(devices)
    closed = compare(results, hosts, ports, old) if old else []
    if old:
        mark_new_devices(devices, old)
    print_results(results, closed, bool(old), devices)

    if args.output:
        created = datetime.now().strftime("%d.%m.%Y %H:%M")
        if args.output.suffix.lower() == ".json":
            content = report_json(results, args.target, created, ports, devices)
        else:
            content = render_html(results, args.target, created, closed, (len(hosts), len(ports)), bool(old), devices)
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
