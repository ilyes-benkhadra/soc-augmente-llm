#!/usr/bin/env bash
# Télécharge le PCAP EternalBlue de référence (SANS ISC, 14/04/2017) et vérifie son intégrité.
# Usage : ./fetch_pcap.sh [dossier_destination]   (défaut : ~/pcaps)
# À exécuter sur Security Onion (seule machine du lab avec accès Internet).
set -euo pipefail

URL="https://isc.sans.edu/diaryimages/eternalblue.pcap"
SHA256="17fe89310f386bc4ff1db079b6e17f5c4737f6bfc1761044960593d57b778a24"
DEST_DIR="${1:-$HOME/pcaps}"
DEST="$DEST_DIR/eternalblue.pcap"

mkdir -p "$DEST_DIR"
curl -fL --retry 3 -o "$DEST" "$URL"

echo "$SHA256  $DEST" | sha256sum -c - || { echo "[KO] Hash différent : ne pas importer ce fichier."; exit 1; }
file "$DEST" | grep -q "pcap capture file" || { echo "[KO] Le fichier n'est pas un PCAP."; exit 1; }

echo "[OK] $DEST vérifié ($(stat -c %s "$DEST") octets)"
