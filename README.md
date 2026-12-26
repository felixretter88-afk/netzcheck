#Einleitung

Ich habe dieses Projekt gewählt weil es mir selber weiterhilfen wird im Leben. 

# netzcheck

Findet offene TCP-Ports im eigenen Netzwerk, erklärt kurz, was dahintersteckt, und schreibt auf Wunsch einen Report als HTML oder JSON.

Braucht nur Python 3.9 oder neuer, keine weiteren Pakete.

## Verwendung

```bash
# Eigenen PC prüfen
python netzcheck.py 127.0.0.1

# Heimnetz prüfen und Report speichern
python netzcheck.py 192.168.0.0/24 -o report.html

# Bestimmte Ports prüfen
python netzcheck.py 192.168.0.10 -p 22,80,8000-8010
```

| Option | Bedeutung |
|---|---|
| `-p`, `--ports` | Ports oder Bereiche, sonst 20 bekannte Ports |
| `-t`, `--timeout` | Wartezeit pro Port in Sekunden, Standard 0.5 |
| `-o`, `--output` | Report speichern, Endung `.html` oder `.json` |

## So funktioniert es

Das Tool versucht, zu jedem Port eine normale TCP-Verbindung aufzubauen. Klappt das, ist der Port offen. Damit es schnell geht, laufen bis zu 100 Versuche gleichzeitig.

## Grenzen

- Nur TCP und IPv4, kein UDP
- Der Dienst wird aus der Portnummer abgeleitet, nicht am Gerät überprüft
- Firewalls oder ein zu kurzer Timeout können offene Ports verbergen
- Höchstens 1024 Adressen pro Durchlauf

## Nur mit Erlaubnis

Prüfe nur Netze, die dir gehören oder für die du eine Erlaubnis hast. Das gilt auch für Schul- und Firmennetze. Öffentliche Adressen lehnt das Tool ab.

## Tests

```bash
python -m unittest -v
```

## Lizenz

MIT, siehe [LICENSE](LICENSE). Erstellt mit Hilfe von Claude.
