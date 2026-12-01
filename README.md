# Pi-hole Zentrale 🍓

Eine moderne, deutschsprachige Oberfläche für **Pi-hole v6** im Himbeer-Design – plus Anleitung für einen
Pi-hole auf dem Raspberry Pi mit **verschlüsseltem DNS** (Unbound → DNS-over-TLS zu Quad9).

> Inoffizielles Projekt, nicht mit dem Pi-hole-Projekt verbunden. Die Original-Oberfläche bleibt unter `/admin/` erreichbar.

## Oberfläche

Reines HTML/CSS/JavaScript ohne Abhängigkeiten oder externe Server. Spricht ausschließlich mit der offiziellen
Pi-hole-v6-REST-API und läuft direkt auf dem Pi-hole-Webserver.

- **Übersicht** – Kennzahlen, 24-Stunden-Verlauf, Diagramme, häufigste Domains/Blockierte/Geräte
- **Abfragen** – Suche, Filter, Live-Ansicht, Erlauben/Sperren mit einem Klick
- **Domains** – eigene Ausnahmen und Sperren (genau, inkl. Subdomains, Regex)
- **Sperrlisten** – verwalten, Vorschläge, Aktualisieren mit Live-Protokoll
- **Geräte & Gruppen** – unterschiedliche Regeln für unterschiedliche Geräte
- **Lokales DNS** – eigene Namen (A) und Weiterleitungen (CNAME)
- **System** – Auslastung, Temperatur, Versionen, Verschlüsselungs-Status, Einstellungen
- Pausieren mit Countdown, Hell/Dunkel, Handy-Ansicht mit Reiterleiste
- In jedem Reiter eine aufklappbare Erklärung **„So funktioniert's“** für Einsteiger

### Installation

Voraussetzung: Pi-hole v6 und SSH-Zugang zum Pi.

```bash
./ui-installieren.sh pi@<pi-adresse>
```

Das kopiert `ui/` nach `/var/www/html/ui/`, leitet `/` dorthin um und setzt `webserver.serve_all=true`
(sonst liefert Pi-hole nur `/admin/` aus). Danach `http://<pi-adresse>/` öffnen und mit dem Pi-hole-Passwort anmelden.

Pi-hole lässt Browser Dateien eine Stunde zwischenspeichern – nach Änderungen die Versionsnummer `?v=N`
in `ui/index.html` hochzählen.

## Pi-hole mit verschlüsseltem DNS einrichten (Kurzfassung)

1. **Raspberry Pi OS Lite (64-Bit)** auf die SD-Karte schreiben:
   `sudo ./sd-schreiben.sh <image.img>` (schreibt nur auf einen SD-Leser, fragt nach Bestätigung).
2. Die Vorlagen aus `vorlagen/` anpassen (eigener öffentlicher SSH-Schlüssel, feste IP) und als
   `user-data` / `network-config` auf die Boot-Partition kopieren (cloud-init).
3. Auf dem Pi:
   ```bash
   sudo apt install unbound
   sudo cp unbound-pi-hole.conf /etc/unbound/unbound.conf.d/pi-hole.conf   # aus config/
   sudo systemctl disable --now unbound-resolvconf.service
   sudo systemctl restart unbound
   curl -sSL https://install.pi-hole.net -o install.sh && sudo bash install.sh
   sudo pihole-FTL --config dns.upstreams '["127.0.0.1#5335"]'
   # Heimnetz-Namen (z. B. fritz.box) beim Router nachfragen:
   sudo pihole-FTL --config dns.revServers '["true,192.168.178.0/24,192.168.178.1,fritz.box"]'
   sudo pihole setpassword
   ```
4. Im Router (FritzBox: *Heimnetz → Netzwerk → Netzwerkeinstellungen*) den Pi als **lokalen DNS-Server**
   für IPv4 und IPv6 eintragen.

Prüfen, ob verschlüsselt wird: `sudo ss -tnp | grep :853` zeigt Verbindungen von `unbound` zu Quad9.

## Lizenz

MIT
