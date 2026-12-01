#!/bin/bash
# Schreibt ein Raspberry-Pi-OS-Image auf die SD-Karte (nur SD-Leser, mit Sicherheitsprüfungen).
# Aufruf: sudo ./sd-schreiben.sh <image.img> [/dev/mmcblk0]
set -euo pipefail
IMG="${1:-}"
DEV="${2:-/dev/mmcblk0}"
[ "$(id -u)" -eq 0 ] || { echo "Bitte mit sudo starten."; exit 1; }
[ -n "$IMG" ] && [ -f "$IMG" ] || { echo "Aufruf: sudo $0 <image.img> [/dev/mmcblk0]"; exit 1; }
[ -b "$DEV" ] || { echo "$DEV nicht gefunden – SD-Karte steckt nicht?"; exit 1; }
# Sicherheitsprüfungen: muss ein SD-Leser sein (nie die Systemplatte) und zwischen 4 und 256 GB groß
[ "$(lsblk -dno TRAN "$DEV")" = "mmc" ] || { echo "$DEV ist kein SD-Leser – Abbruch."; exit 1; }
SIZE=$(lsblk -bdno SIZE "$DEV")
[ "$SIZE" -gt 4000000000 ] && [ "$SIZE" -lt 256000000000 ] || { echo "Unerwartete Größe – Abbruch."; exit 1; }
findmnt -rno SOURCE | grep -q "^$DEV" && { echo "Karte ist eingehängt – erst aushängen."; exit 1; }
lsblk -o NAME,SIZE,LABEL "$DEV"
read -rp "Diese Karte ($DEV) KOMPLETT überschreiben? Tippe JA: " a
[ "$a" = "JA" ] || { echo "Abgebrochen."; exit 1; }
dd if="$IMG" of="$DEV" bs=4M conv=fsync status=progress
sync
echo "Fertig. Jetzt user-data und network-config auf die Boot-Partition kopieren (siehe vorlagen/)."
