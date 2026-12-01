#!/bin/bash
# Installiert/aktualisiert die Oberfläche auf dem Pi-hole.
# Aufruf: ./ui-installieren.sh [ssh-ziel]   (Standard: pihole, z. B. pi@192.168.178.2)
set -euo pipefail
HOST="${1:-pihole}"
cd "$(dirname "$0")"
tar cf - -C ui . | ssh "$HOST" 'sudo mkdir -p /var/www/html/ui && sudo tar xf - -C /var/www/html/ui && sudo chmod -R a+rX /var/www/html/ui'
ssh "$HOST" 'sudo tee /var/www/html/index.html >/dev/null' < root-index.html
ssh "$HOST" 'sudo pihole-FTL --config webserver.serve_all true >/dev/null'
echo "Fertig: http://<pi-adresse>/ui/  (bei Änderungen ?v=N in ui/index.html hochzählen)"
