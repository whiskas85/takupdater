#!/bin/bash
# =============================================================================
#  updateApp.sh — eseguito SUL SERVER. Pubblica l'app e riavvia il servizio.
#  Lanciabile a mano (./updateApp.sh) o richiamato da deploy.ps1 via ssh.
# =============================================================================
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"   # es. /home/takadmin/takupdater
PUBLISH_DIR="/opt/takupdater"
SERVICE="takupdater"

cd "$PROJECT_DIR"

echo "[*] .NET: $(dotnet --version 2>/dev/null || echo 'NON TROVATO')"
echo "[*] Pubblicazione in $PUBLISH_DIR…"
dotnet publish -c Release -o "$PUBLISH_DIR"

echo "[*] Riavvio servizio $SERVICE…"
sudo systemctl restart "$SERVICE"

echo "[*] Stato:"
systemctl --no-pager -l status "$SERVICE" | head -n 8
echo "[✓] Aggiornamento completato."
