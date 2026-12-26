# netzcheck

[![Tests](https://github.com/felixretter88-afk/netzcheck/actions/workflows/tests.yml/badge.svg)](https://github.com/felixretter88-afk/netzcheck/actions/workflows/tests.yml)

Findet offene TCP-Ports im eigenen Netzwerk und erklärt verständlich, was sie bedeuten und was du tun kannst.

![Das Ergebnis in netzcheck, mit erfundenen Geräten](vorschau.png)

Braucht nur Python 3.9 oder neuer, keine weiteren Pakete.

## Einleitung

Ich habe dieses Projekt gewählt weil es mir selber weiterhilfen wird im Leben.

## Was es kann

- Findet auch Geräte ohne offene Ports
- Merkt sich eigene Namen wie „Mamas Handy“
- Zeigt Gerätenamen, wenn das Netzwerk welche liefert, und schätzt sonst die Art des Geräts
- Erkennt SSH, HTTP, FTP, SMTP, POP3, IMAP und VNC an ihrer Antwort
- Teilt offene Ports in hohes, mittleres und niedriges Risiko ein
- Vergleicht mit einem früheren Report und zeigt, welche Geräte und Ports neu sind

## Verwendung

Ohne Angaben öffnet sich die Oberfläche im Browser:

```bash
python netzcheck.py
```

Sie läuft nur auf deinem PC und braucht kein Internet. Im Terminal geht es auch direkt:

```bash
# Eigenen PC prüfen
python netzcheck.py 127.0.0.1

# Heimnetz prüfen und Report zum Anschauen speichern
python netzcheck.py 192.168.0.0/24 -o report.html

# Bestimmte Ports prüfen
python netzcheck.py 192.168.0.10 -p 22,80,8000-8010

# Stand merken und später vergleichen
python netzcheck.py 192.168.0.0/24 -o report-alt.json
python netzcheck.py 192.168.0.0/24 -c report-alt.json
```

| Option | Bedeutung |
|---|---|
| `-p`, `--ports` | Ports oder Bereiche, sonst 20 bekannte Ports |
| `-t`, `--timeout` | Wartezeit pro Port in Sekunden, Standard 0.5 |
| `-o`, `--output` | Report speichern, Endung `.html` oder `.json` |
| `-c`, `--compare` | Mit einem früheren JSON-Report vergleichen |
| `--fast` | Ohne Gerätenamen und Diensterkennung |

## So funktioniert es

Das Tool versucht, zu jedem Port eine normale TCP-Verbindung aufzubauen. Klappt das, ist der Port offen. Bis zu 100 Versuche laufen gleichzeitig. Danach liest es bei den offenen Ports, womit sich der Dienst meldet. Nur typische Web-Ports werden dafür kurz angefragt.

## Grenzen

- Nur TCP und IPv4, kein UDP
- Schlafende Geräte können fehlen, und Geräte ohne offene Ports findet es nur im eigenen Netz
- Meldet sich ein Dienst nicht, wird er nur aus der Portnummer abgeleitet
- Das Risiko ist eine grobe Einschätzung nach Dienst, keine Sicherheitsprüfung
- Firewalls oder ein zu kurzer Timeout können offene Ports verbergen
- Höchstens 1024 Adressen und 500.000 Prüfungen pro Durchlauf

## Deine Daten

Die Namen liegen nur auf deinem PC in der Datei `.netzcheck.json` in deinem Benutzerordner. Gespeicherte Reports enthalten IP- und MAC-Adressen, lade sie also nicht öffentlich hoch.

## Nur mit Erlaubnis

Prüfe nur Netze, die dir gehören oder für die du eine Erlaubnis hast. Das gilt auch für Schul- und Firmennetze. Öffentliche Adressen lehnt das Tool ab.

## Tests

```bash
python -m unittest -v
```

## Lizenz

MIT, siehe [LICENSE](LICENSE). Erstellt mit Hilfe von Claude. Icons: Lucide (ISC).
