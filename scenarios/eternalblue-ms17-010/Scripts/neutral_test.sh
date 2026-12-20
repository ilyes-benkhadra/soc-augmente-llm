#!/usr/bin/env bash
# Test neutre de la chaîne PCAP -> Suricata -> Elastic -> console (cf. FICHE.md §7).
# Déclenche la signature SID 2100498 "GPL ATTACK_RESPONSE id check returned root" avec un trafic inoffensif :
# httpbin.org renvoie la chaîne "uid=0(root) gid=0(root) groups=0(root)".
# Usage : ./neutral_test.sh            (sur Security Onion, en SSH)
# Variable optionnelle : IFACE (défaut ens18 = interface de gestion avec accès Internet)
set -euo pipefail

IFACE="${IFACE:-ens18}"
OUT="/tmp/test-neutre-$(date -u +%Y%m%dT%H%M%SZ).pcap"
URL="http://httpbin.org/base64/dWlkPTAocm9vdCkgZ2lkPTAocm9vdCkgZ3JvdXBzPTAocm9vdCk="

sudo -v
# Checksum offload désactivé pendant la capture (paquets émis enregistrés avec un checksum valide).
sudo ethtool -K "$IFACE" tx off >/dev/null
trap 'sudo ethtool -K "$IFACE" tx on >/dev/null' EXIT

sudo timeout 20 tcpdump -i "$IFACE" -Z root -w "$OUT" tcp port 80 &
sleep 3
curl -s "$URL"; echo
wait || true   # timeout renvoie 124 : attendu

if sudo tcpdump -nr "$OUT" -A 2>/dev/null | grep -q "uid=0(root)"; then
  echo "[OK] Motif présent dans $OUT"
else
  echo "[KO] Motif absent : capture à refaire"; exit 1
fi

echo "DÉBUT import : $(date -u '+%F %T UTC')"
sudo so-import-pcap "$OUT"
echo "FIN import   : $(date -u '+%F %T UTC')"
echo "Hunt : import.id:<ID ci-dessus> AND event.dataset:suricata.alert  -> attendu : SID 2100498"
