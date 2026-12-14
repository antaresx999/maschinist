"""Anwendungen, zweiter Teil: Konfigurationsdateien lesen und schreiben, eigene Aktionen auslösen.

Was davon geht, bestimmt der Server (Entscheid 20): Sein Administrator führt zwei Listen, die root gehören –

- ``/etc/maschinist/dateien``: je Zeile der ganze Pfad einer Datei, die Maschinist lesen und schreiben darf;
- ``/etc/maschinist/aktionen``: je Zeile der Name einer Aktion und dahinter der Befehl. Maschinist nennt nur den Namen.

Von jeder Datei merkt sich Maschinist die Fassungen, die es gesehen oder geschrieben hat – verschlüsselt mit dem
Schlüssel des Tresors, denn Konfigurationsdateien enthalten Passwörter. Geschrieben wird nur, wenn die Datei auf dem
Server noch so ist, wie sie gelesen wurde; sonst hat sie inzwischen jemand geändert.
"""
import base64
import binascii
import difflib
import hashlib

from . import apps, db, ssh, vault

PURPOSE = "app:file"
SIZE_MAX = 262144               # grösser ist keine Konfigurationsdatei – so hält es auch das Programm auf dem Server
KEEP = 30                       # so viele Fassungen je Datei bleiben
ACTION_WAIT = 130               # Sekunden für eine Aktion; der Server bricht sie nach 110 ab
ORIGINS = ("found", "written", "restored")


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def get(conn, app_id, file_id):
    return db.one(conn, "SELECT * FROM app_files WHERE id=? AND app_id=?", (file_id, app_id))


def action(conn, app_id, action_id):
    return db.one(conn, "SELECT * FROM app_actions WHERE id=? AND app_id=?", (action_id, app_id))


# --------------------------------------------------------------------------- #
# Lesen und schreiben
# --------------------------------------------------------------------------- #

def as_text(raw):
    """Der Inhalt als Text – oder None, wenn es keiner ist (dann zeigt und ändert Maschinist ihn nicht)."""
    if b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def read(entry, path):
    """Liest die Datei vom Server: {"raw", "text", "sha256", "size", "owner", "mode", "mtime"}. Wirft ``ssh.SshError``."""
    head, output = apps._reply(apps._ssh(entry["system_id"], "datei", "lesen " + path, timeout=60), "datei")
    try:
        raw = base64.b64decode(output, validate=False)
    except (binascii.Error, ValueError):
        raise ssh.SshError("Die Antwort des Servers ist unvollständig.", "script")
    if head.get("rueckgabe") != "0" or sha256(raw) != head.get("sha256"):       # unterwegs verändert oder abgeschnitten
        raise ssh.SshError("Die Antwort des Servers ist unvollständig.", "script")
    return {"raw": raw, "text": as_text(raw), "sha256": head["sha256"], "size": len(raw), "owner": head.get("besitzer", ""),
            "mode": head.get("rechte", ""), "mtime": int(head["geaendert"]) if head.get("geaendert", "").isdigit() else None}


def write(entry, path, text, base):
    """Schreibt die Datei neu – nur, wenn sie auf dem Server noch die Prüfsumme ``base`` hat. Gibt die Prüfsumme der
    neuen Fassung zurück. Wirft ``ssh.SshError`` (``cause`` 'changed': inzwischen geändert)."""
    raw = text.encode("utf-8")
    if len(raw) > SIZE_MAX:
        raise ssh.SshError("Der Inhalt ist grösser als {} KiB.".format(SIZE_MAX // 1024), "nofile")
    head, _ = apps._reply(apps._ssh(entry["system_id"], "datei", "schreiben {} {}".format(path, base), timeout=60,
                                    data=base64.encodebytes(raw)), "datei")
    if head.get("rueckgabe") != "0" or head.get("sha256") != sha256(raw):       # der Server hat etwas anderes geschrieben
        raise ssh.SshError("Der Server meldet nach dem Schreiben eine andere Prüfsumme.", "script")
    return head["sha256"]


def line_ends(text, like):
    """Der Browser schickt Zeilenenden als CR LF. Die Datei behält die Art ihrer bisherigen Fassung."""
    text = text.replace("\r\n", "\n")
    return text.replace("\n", "\r\n") if "\r\n" in like else text


# --------------------------------------------------------------------------- #
# Fassungen
# --------------------------------------------------------------------------- #

def remember(conn, file_id, text, origin, username=""):
    """Hält eine Fassung fest. Eine vorgefundene nur, wenn sie anders ist als die jüngste – sonst entstünde bei jedem
    Ansehen eine. Gibt die Nummer der Fassung zurück."""
    assert origin in ORIGINS
    raw = text.encode("utf-8")
    digest = sha256(raw)
    last = db.one(conn, "SELECT id, sha256 FROM app_file_versions WHERE file_id=? ORDER BY id DESC LIMIT 1", (file_id,))
    if origin == "found" and last and last["sha256"] == digest:
        return last["id"]
    version_id = conn.execute("INSERT INTO app_file_versions (file_id, username, origin, sha256, size, content) VALUES (?,?,?,?,?,?)",
                              (file_id, username[:80], origin, digest, len(raw), vault.encrypt(text, PURPOSE))).lastrowid
    conn.execute("DELETE FROM app_file_versions WHERE file_id=? AND id NOT IN (SELECT id FROM app_file_versions WHERE file_id=? "
                 "ORDER BY id DESC LIMIT ?)", (file_id, file_id, KEEP))
    return version_id


def versions(conn, file_id):
    """Die Fassungen einer Datei, die jüngste zuerst – ohne ihren Inhalt."""
    return db.all_(conn, "SELECT id, created_at, username, origin, sha256, size FROM app_file_versions WHERE file_id=? ORDER BY id DESC", (file_id,))


def version_text(conn, file_id, version_id=None, digest=None):
    """Der Inhalt einer Fassung – über ihre Nummer oder ihre Prüfsumme. None, wenn es sie nicht gibt oder der Tresor sie
    nicht mehr öffnet (etwa nach einer Wiederherstellung mit anderem Schlüssel)."""
    if version_id is not None:
        row = db.one(conn, "SELECT content FROM app_file_versions WHERE file_id=? AND id=?", (file_id, version_id))
    else:
        row = db.one(conn, "SELECT content FROM app_file_versions WHERE file_id=? AND sha256=? ORDER BY id DESC LIMIT 1", (file_id, digest))
    if not row:
        return None
    try:
        return vault.decrypt(row["content"], PURPOSE)
    except vault.VaultError:
        return None


def diff(old, new, name):
    """Der Unterschied zweier Fassungen, Zeile für Zeile: [(Art, Text)] mit Art 'head', 'hunk', 'add', 'del' oder 'same'."""
    found = []
    for line in difflib.unified_diff(old.splitlines(), new.splitlines(), name, name, lineterm="", n=3):
        kind = ("head" if line.startswith(("---", "+++")) else "hunk" if line.startswith("@@") else
                "add" if line.startswith("+") else "del" if line.startswith("-") else "same")
        found.append((kind, line))
    if not found and old != new:        # nur das Zeilenende am Schluss ist anders
        found.append(("hunk", "@@ Zeilenende am Schluss @@"))
    return found


# --------------------------------------------------------------------------- #
# Eigene Aktionen
# --------------------------------------------------------------------------- #

def run_action(entry, name):
    """Löst die Aktion auf dem Server aus. Gibt (Rückgabe des Befehls, Ausgabe) zurück; die Rückgabe 124 heisst: nach
    110 Sekunden abgebrochen. Wirft ``ssh.SshError`` – mit ``cause`` 'unlisted', wenn der Server sie nicht kennt."""
    head, output = apps._reply(apps._ssh(entry["system_id"], "aktion", name, timeout=ACTION_WAIT), "aktion")
    code = head.get("rueckgabe", "")
    return (int(code) if code.lstrip("-").isdigit() else -1), output.rstrip("\n")
