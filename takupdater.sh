#!/bin/bash
set -euo pipefail

# =============================================================================
#  TAK Updater — script unico (avvio app + installazione/pulizia)
#
#   ./takupdater.sh                 avvia l'app web (installa .NET, build, run come root)
#   ./takupdater.sh install [file]  installa un .deb (se omesso: l'ultimo in ~/Scaricati)
#   ./takupdater.sh clean  <file>   rimuove il .deb ed elimina la copia anche dal Cestino
#
#  L'app richiama questo stesso script per installare: una sola logica, sia
#  manualmente sia dall'interfaccia web. Download in ~/Scaricati (TAK_DL_DIR per override).
#
#  NB: questo è l'avvio MANUALE (per test/uso diretto). Per l'avvio permanente al
#  boot usa il servizio systemd: non lanciare entrambi insieme (stessa porta).
#  L'app parte non protetta; la protezione si attiva dall'interfaccia («Protezione sito»).
#  Interfaccia raggiungibile sotto il prefisso /takupdater.
# =============================================================================

PORT="${TAK_PORT:-8770}"
PATTERN="takserver*.deb"

# Home dell'utente reale (anche quando si gira sotto sudo)
real_home() {
  if [[ -n "${SUDO_USER:-}" ]]; then getent passwd "$SUDO_USER" | cut -d: -f6; else echo "$HOME"; fi
}
DOWNLOAD_DIR="${TAK_DL_DIR:-$(real_home)/Scaricati}"

purge_trash() {
  local base="$1" home; home="$(real_home)"
  local tf="$home/.local/share/Trash/files" ti="$home/.local/share/Trash/info"
  shopt -s nullglob
  for f in "$tf/$base"*;          do rm -f -- "$f"; done
  for f in "$ti/$base"*.trashinfo; do rm -f -- "$f"; done
  shopt -u nullglob
}

# Esegue un comando con privilegi: diretto se root, via SUDO_PASS se fornita
# (dall'app), altrimenti con sudo interattivo (uso manuale da terminale).
run_priv() {
  if [[ $EUID -eq 0 ]]; then "$@"
  elif [[ -n "${SUDO_PASS:-}" ]]; then echo "$SUDO_PASS" | sudo -S -p '' "$@"
  else sudo "$@"
  fi
}

do_install() {
  local file="$1"
  [[ -f "$file" ]] || { echo "❌ File non trovato: $file"; exit 1; }
  echo "🚀 Installazione: $file"
  if [[ "$file" == *.rpm ]]; then
    run_priv dnf install -y -- "$file"
  else
    run_priv apt-get update || true
    run_priv apt-get install -y -- "$file"
  fi
  echo "✅ Installazione completata."
}

do_clean() {
  local file="$1"
  echo "🧹 Rimozione: $file"
  rm -f -- "$file" || true
  purge_trash "$(basename -- "$file")"
  echo "✅ Rimosso (incluso il Cestino)."
}

serve() {
  cd "$(dirname "$0")"
  if ! command -v dotnet >/dev/null 2>&1 || ! dotnet --list-sdks 2>/dev/null | grep -q '^8\.'; then
    echo "[*] Installazione .NET 8 SDK…"
    if ! sudo apt-get install -y dotnet-sdk-8.0 2>/dev/null; then
      . /etc/os-release
      tmp="$(mktemp --suffix=.deb)"
      wget -qO "$tmp" "https://packages.microsoft.com/config/${ID}/${VERSION_ID}/packages-microsoft-prod.deb"
      sudo dpkg -i "$tmp"; rm -f "$tmp"
      sudo apt-get update; sudo apt-get install -y dotnet-sdk-8.0
    fi
  fi
  echo "[*] .NET: $(dotnet --version)"
  echo "[*] Build (Release)…"
  dotnet publish -c Release -o ./publish
  echo "[*] Avvio su https://<ip-LAN>:${PORT}/takupdater/ (Ctrl+C per uscire)…"
  exec sudo env "TAK_DL_DIR=$DOWNLOAD_DIR" ./publish/takupdater --port "$PORT"
}

case "${1:-serve}" in
  install)
    shift
    file="${1:-}"
    if [[ -z "$file" ]]; then
      file="$(ls -t -- "$DOWNLOAD_DIR"/$PATTERN 2>/dev/null | head -1 || true)"
      [[ -n "$file" ]] || { echo "❌ Nessun $PATTERN in $DOWNLOAD_DIR"; exit 1; }
      echo "🆕 Più recente: $file"
      read -r -p "Installare questo file? [S/n]: " r; r="${r:-S}"
      [[ "$r" =~ ^[Ss]$ ]] || { echo "Annullato."; exit 0; }
    fi
    do_install "$file"
    ;;
  clean)
    shift
    do_clean "${1:?Specificare il file da rimuovere}"
    ;;
  serve|"")
    serve
    ;;
  *)
    echo "Uso: $0 [serve | install [file.deb] | clean <file.deb>]"
    exit 1
    ;;
esac
