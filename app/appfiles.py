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
import json

from . import apps, audit, config, db, hosts, i18n, ssh, tasks, updates, vault

PURPOSE = "app:file"
SIZE_MAX = 262144               # grösser ist keine Konfigurationsdatei – so hält es auch das Programm auf dem Server
KEEP = 30                       # so viele Fassungen je Datei bleiben
ACTION_WAIT = 130               # Sekunden für eine Aktion; der Server bricht sie nach 110 ab
ORIGINS = ("found", "written", "restored")
KIND = "app_action"             # der Auftrag, der eine Aktion als eigenen Lauf auf dem Server verfolgt
AVAILABLE = 10                  # mit dieser Rückgabe sagt die Prüf-Aktion: Ein Update steht bereit (0: aktuell)
CHECK_EVERY, CHECK_RETRY = 24, 6        # Stunden bis zur nächsten Prüfung – und bis zum nächsten Versuch, wenn sie scheiterte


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


# --------------------------------------------------------------------------- #
# Aktionen als eigener Lauf – für alles, was länger dauert, etwa das Update einer Anwendung
# --------------------------------------------------------------------------- #

def _t(key, **kw):
    return i18n.translate(config.DEFAULT_LANG, key, **kw)


def _runs(conn, app_id, states=None, limit=200):
    rows = db.all_(conn, "SELECT id, title, state, created_at, started_at, finished_at, username, result, params FROM jobs WHERE kind=? "
                         "ORDER BY id DESC LIMIT ?", (KIND, limit))
    found = []
    for row in rows:
        params = json.loads(row.pop("params") or "{}")
        if params.get("app_id") == app_id and (not states or row["state"] in states):
            row["name"] = params.get("name", "")
            found.append(row)
    return found


def recent(conn, app_id, limit=5):
    """Die jüngsten Läufe von Aktionen dieser Anwendung."""
    return _runs(conn, app_id)[:limit]


def start_run(conn, user, entry, row):
    """Stellt den Lauf einer Aktion in die Warteschlange und gibt die Nummer des Auftrags zurück. Läuft dieselbe Aktion
    dieser Anwendung schon, ist es dessen Nummer."""
    busy = [r for r in _runs(conn, entry["id"], ("queued", "running")) if r["name"] == row["name"]]
    return busy[0]["id"] if busy else tasks.submit(conn, KIND, title=row["label"], user=user, system_id=entry["system_id"],
                                                   params={"app_id": entry["id"], "name": row["name"], "label": row["label"]})


@tasks.handler(KIND)
def _job(job, write):
    """Startet die Aktion auf dem Server als eigenen Lauf und verfolgt ihn, bis er fertig ist."""
    params = job["params"]
    name, label = params.get("name") or "", params.get("label") or ""
    with db.get() as conn:
        entry = apps.get(conn, params.get("app_id") or 0)
    if not entry or not ssh.ACTION.fullmatch(name):
        raise tasks.Failed(_t("upd.err_gone"))
    system_id = entry["system_id"]
    who = {"id": job["user_id"], "username": job["username"]} if job["user_id"] else (job["username"] or None)

    def note(text, ok):
        with db.get() as conn:
            audit.record(conn, "app_custom", who=who, system={"id": system_id, "name": entry["system_name"]}, ok=ok,
                         detail="{} – {} ({}): {}".format(entry["name"], label, name, text))

    try:
        try:
            head, _ = updates.call(system_id, "starten", name)
        except updates.NotPossible:
            raise tasks.Failed(_t("app.cause_noaccess"))
        except ssh.SshError as exc:
            known = {"unlisted": "app.cause_unlisted_action", "locked": "app.cause_locked"}.get(exc.cause)
            raise tasks.Failed(_t(known) if known else str(exc))
        run = head.get("auftrag") or ""
        write(_t("upd.job_started", run=run) if head.get("neu") == "1" else _t("upd.job_joined", run=run))
        code = updates.follow(run, lambda offset: updates.call(system_id, "verlauf", "{} {}".format(name, offset), timeout=60, lossless=True), write)
    except tasks.Failed as exc:
        note(str(exc), False)
        raise
    note("Rückgabe {}".format(code), code == "0")
    try:                                # wie es der Anwendung jetzt geht – und ob noch ein Update aussteht
        apps.poll_system(system_id)
        if code == "0" and entry["update_action"] == name and entry["check_action"]:
            check_update(entry["id"])
    except Exception:                   # der Lauf selbst ist fertig; das Nachlesen holt die nächste Runde nach
        pass
    if code != "0":
        raise tasks.Failed(_t("app.run_code", code=code))
    return _t("app.run_done")


# --------------------------------------------------------------------------- #
# Steht ein Update der Anwendung bereit?
# --------------------------------------------------------------------------- #

def check_update(app_id, who=None):
    """Löst die Prüf-Aktion der Anwendung aus und hält fest, was sie sagt: Rückgabe 0 heisst «aktuell», 10 heisst «ein
    Update steht bereit»; alles andere gilt als gescheiterte Prüfung. Gibt True, False oder None (gescheitert) zurück."""
    with db.get() as conn:
        entry = apps.get(conn, app_id)
    if not entry or not entry["check_action"]:
        return None
    name, available, detail = entry["check_action"], None, ""
    try:
        code, output = run_action(entry, name)
        last = (output.strip().splitlines() or [""])[-1][:300]
        if code in (0, AVAILABLE):
            available, detail = code == AVAILABLE, last
        else:
            detail = "Rückgabe {}{}".format(code, ": " + last if last else "")
    except ssh.SshError as exc:
        detail = "{}{}".format("[{}] ".format(exc.cause) if exc.cause else "", exc)[:300]
    with db.get() as conn:
        if conn.execute("SELECT 1 FROM apps WHERE id=?", (app_id,)).fetchone():
            conn.execute("INSERT INTO app_updates (app_id, available, detail) VALUES (?,?,?) ON CONFLICT(app_id) DO UPDATE SET "
                         "checked_at=datetime('now'), available=excluded.available, detail=excluded.detail",
                         (app_id, None if available is None else int(available), detail))
            audit.record(conn, "app_custom", who=who, system={"id": entry["system_id"], "name": entry["system_name"]}, ok=available is not None,
                         detail="{} – {}: {}".format(entry["name"], name, detail or ("Update" if available else "aktuell")))
    return available


def check_due():
    """Prüft die Anwendungen, deren letzte Prüfung einen Tag her ist (eine gescheiterte: sechs Stunden) – aber nur dort,
    wo der Server die Aktion freigegeben hat; sonst schriebe Maschinist jede Runde eine Ablehnung ins Protokoll."""
    with db.get() as conn:
        rows = db.all_(conn, "SELECT a.id, a.system_id, a.check_action FROM apps a LEFT JOIN app_updates u ON u.app_id=a.id "
                             "WHERE a.check_action<>'' AND (u.checked_at IS NULL OR u.checked_at < datetime('now', ?) OR "
                             "(u.available IS NULL AND u.checked_at < datetime('now', ?))) ORDER BY a.id",
                       ("-{} hours".format(CHECK_EVERY), "-{} hours".format(CHECK_RETRY)))
        due = []
        for row in rows:
            host = hosts.state(conn, row["system_id"])
            command = apps.releases(conn, row["system_id"])["actions"].get(row["check_action"])
            if host and host["can_files"] and command and command != apps.PLACEHOLDER:
                due.append(row["id"])
    for app_id in due:
        tasks.spawn(check_update, app_id)
    return due


tasks.every(3600, "anwendungs-updates")(check_due)
