"""Einstellungen über Umgebungsvariablen (siehe deploy/maschinist.env)."""
import os
import secrets
import time
from pathlib import Path


def _env(name, default=""):
    return os.environ.get("MASCHINIST_" + name, default)


DATA_DIR = Path(_env("DATA", "/var/lib/maschinist")).resolve()
DB_PATH = DATA_DIR / "maschinist.db"

SITE_NAME = _env("SITE_NAME", "Maschinist")
# Sprache für Besucher, deren Browser keine der vier Sprachen wünscht
DEFAULT_LANG = _env("LANGUAGE", "de")
COOKIE_SECURE = _env("COOKIE_SECURE", "0") == "1"
ADMIN_USER = _env("ADMIN_USER", "admin")
ADMIN_PASSWORD = _env("ADMIN_PASSWORD", "")
SESSION_DAYS = int(_env("SESSION_DAYS", "14"))
PASSWORD_MIN = 10

# Tresor: Mit diesem Schlüssel sind die Zugangsdaten der Systeme in der Datenbank verschlüsselt. Er entsteht beim
# ersten Start. Wer Datenbank und Schlüssel hat, kann sie lesen – die Datei gehört darum nur dem Dienst.
VAULT_KEY = Path(_env("VAULT_KEY", str(DATA_DIR / "vault.key")))
# Sicherung: das Programm «borg» (leer = im Suchpfad) und die Einstellungsdatei, die mitgesichert wird
BORG_BIN = _env("BORG_BIN", "")
ENV_FILE = Path(_env("ENV_FILE", "/etc/maschinist.env"))
BACKUP_DIR = DATA_DIR / "sicherung"
# IPMI: das Programm «ipmitool» (leer = im Suchpfad) und wie oft (Sekunden) die BMC abgefragt werden; 0 = nie von selbst
IPMITOOL_BIN = _env("IPMITOOL_BIN", "")
IPMI_SECONDS = int(_env("IPMI_SECONDS", "60"))
# SSH: die Programme «ssh» und «ssh-keyscan» (leer = im Suchpfad) und wie oft (Sekunden) die Server abgefragt werden;
# 0 = nie von selbst
SSH_BIN = _env("SSH_BIN", "")
SSH_KEYSCAN_BIN = _env("SSH_KEYSCAN_BIN", "")
SSH_SECONDS = int(_env("SSH_SECONDS", "60"))
RUN_DIR = DATA_DIR / "run"      # kurzlebige Dateien für den Aufruf von ssh und snmpbulkwalk; nur der Dienst darf hinein
# SNMP: das Programm «snmpbulkwalk» von net-snmp (leer = im Suchpfad) und wie oft (Sekunden) die Geräte abgefragt
# werden; 0 = nie von selbst
SNMPWALK_BIN = _env("SNMPWALK_BIN", "")
SNMP_SECONDS = int(_env("SNMP_SECONDS", "60"))


def ensure_dirs():
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def secret_key():
    """Schlüssel für die Sitzungs-Cookies: aus der Umgebung oder einmalig erzeugt im Datenordner."""
    env = _env("SECRET_KEY")
    if env:
        return env
    path = DATA_DIR / "secret.key"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_urlsafe(48))
    except FileExistsError:
        pass
    for _ in range(50):
        key = path.read_text().strip()
        if key:
            return key
        time.sleep(0.05)
    raise RuntimeError("secret.key ist leer")
