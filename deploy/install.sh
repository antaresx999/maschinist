#!/usr/bin/env bash
# Installiert oder aktualisiert Maschinist auf Debian (x64 und ARM, auch Raspberry Pi OS).
# Als root im Projektordner ausführen:
#   ./deploy/install.sh
# Update: git pull && ./deploy/install.sh   (Daten und /etc/maschinist.env bleiben erhalten)
set -euo pipefail

APP_DIR=/opt/maschinist
DATA_DIR=/var/lib/maschinist
ENV_FILE=/etc/maschinist.env
SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"

if [[ $EUID -ne 0 ]]; then echo "Bitte als root ausführen (z. B. mit sudo)." >&2; exit 1; fi
if ! command -v apt-get >/dev/null; then echo "Dieses Skript ist für Debian gedacht." >&2; exit 1; fi

echo "==> Pakete installieren"
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-venv rsync curl ca-certificates borgbackup openssh-client ipmitool iputils-ping snmp >/dev/null
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
  echo "Maschinist braucht Python 3.11 oder neuer (Debian 12 oder neuer)." >&2; exit 1
fi

echo "==> Systembenutzer 'maschinist'"
id maschinist &>/dev/null || useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin maschinist

echo "==> Programmdateien nach $APP_DIR"
mkdir -p "$APP_DIR" "$DATA_DIR"
rsync -a --delete --exclude venv --exclude '__pycache__' "$SRC_DIR/app" "$SRC_DIR/requirements.txt" "$APP_DIR/"
[[ -x "$APP_DIR/venv/bin/python" ]] || python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install -q --upgrade pip
"$APP_DIR/venv/bin/pip" install -q -r "$APP_DIR/requirements.txt"
chown -R maschinist:maschinist "$DATA_DIR"
chmod 750 "$DATA_DIR"

if [[ ! -f "$ENV_FILE" ]]; then
  cp "$SRC_DIR/deploy/maschinist.env" "$ENV_FILE"
  chmod 640 "$ENV_FILE"
  chgrp maschinist "$ENV_FILE"
  echo "    $ENV_FILE angelegt"
fi
cp "$SRC_DIR/deploy/maschinist.service" /etc/systemd/system/maschinist.service

echo "==> Dienst starten"
systemctl daemon-reload
systemctl enable maschinist >/dev/null
systemctl restart maschinist

PORT=$(. "$ENV_FILE"; echo "${MASCHINIST_PORT:-8080}")
for _ in $(seq 1 30); do
  curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && break
  sleep 1
done
if ! curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then
  echo "Der Dienst antwortet nicht. Protokoll: journalctl -u maschinist -n 50" >&2
  systemctl --no-pager --lines=20 status maschinist || true
  exit 1
fi

if [[ -f "$DATA_DIR/initial-admin-password.txt" ]]; then
  echo
  echo "==> Erstes Administrator-Konto:"
  cat "$DATA_DIR/initial-admin-password.txt"
  echo "(Nach der ersten Anmeldung Passwort ändern und Datei löschen: rm $DATA_DIR/initial-admin-password.txt)"
fi
IP=$(hostname -I 2>/dev/null | awk '{print $1}')
echo
echo "Fertig: http://${IP:-localhost}:$PORT"
