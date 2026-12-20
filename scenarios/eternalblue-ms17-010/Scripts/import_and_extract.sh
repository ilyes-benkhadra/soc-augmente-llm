#!/usr/bin/env bash
# Rejoue un PCAP dans Security Onion (so-import-pcap), journalise les heures de début/fin (UTC)
# et extrait les alertes Suricata au format JSONL (une alerte par ligne) pour l'enrichissement LLM.
# Usage : ./import_and_extract.sh <fichier.pcap> [dossier_sortie]
# Sorties : import-<horodatage>.log  et  alerts-<import.id>.jsonl
#
# Choix de sécurité : AUCUN contenu de paquet (payload, payload_printable, packet) n'est extrait.
# Ces champs sont contrôlés par l'attaquant (risque d'injection de prompt) et sans valeur pour le LLM.
set -euo pipefail

PCAP="${1:?usage: $0 <fichier.pcap> [dossier_sortie]}"
OUTDIR="${2:-$(dirname "$(readlink -f "$PCAP")")}"
LOG="$OUTDIR/import-$(date -u +%Y%m%dT%H%M%SZ).log"
command -v jq >/dev/null || { echo "jq est requis"; exit 1; }

sudo -v
echo "DÉBUT import : $(date -u '+%F %T UTC')" | tee "$LOG"
sudo so-import-pcap "$PCAP" | tee -a "$LOG"
echo "FIN import   : $(date -u '+%F %T UTC')" | tee -a "$LOG"

ID=$(grep -oE 'identifier to import: [0-9a-f]{32}' "$LOG" | awk '{print $NF}' || true)
if [ -z "$ID" ]; then
  echo "[KO] Identifiant d'import introuvable dans la sortie (PCAP déjà importé ?). Voir $LOG"; exit 1
fi
echo "Import ID : $ID" | tee -a "$LOG"

OUT="$OUTDIR/alerts-$ID.jsonl"
sudo sh -c "cat /nsm/import/$ID/suricata/eve-*.json" \
 | jq -c 'select(.event_type=="alert") | {
     timestamp, flow_id, community_id, src_ip, src_port, dest_ip, dest_port, app_proto, direction,
     sid: .alert.signature_id, rev: .alert.rev, signature: .alert.signature,
     category: .alert.category, severity: .alert.severity }' \
 > "$OUT"

echo "[OK] $(wc -l < "$OUT") alerte(s) extraite(s) -> $OUT" | tee -a "$LOG"
