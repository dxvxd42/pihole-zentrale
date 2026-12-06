# Pi-hole Zentrale

Eigene Oberfläche für Pi-hole v6 (reines HTML/CSS/JS gegen die Pi-hole-REST-API) + Einrichtungsanleitung. **Öffentliches Repo** (dxvxd42/pihole-zentrale): keine Passwörter, IPs aus dem Heimnetz oder persönlichen Daten committen.

## Befehle
- `./ui-installieren.sh [ssh-ziel]`: `ui/` auf den Pi kopieren (Standard-Ziel `pihole`, siehe `~/.ssh/config`)
- Nach Änderungen an `ui/` die Versionsnummer `?v=N` in `ui/index.html` hochzählen (Pi-hole cacht 1 Stunde).
- `sd-schreiben.sh`: SD-Karte schreiben, braucht sudo, nur nach Rückfrage.

## Hinweise
- Am Pi selbst nur mit Zustimmung etwas ändern (Listen, Einstellungen, Neustart).
