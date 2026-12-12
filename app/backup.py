"""Sicherung und Wiederherstellung mit Borg.

Gesichert werden ein in sich stimmiger Stand der Datenbank (Benutzer, Rechte, Systeme, Zugänge, Protokoll), der
Schlüssel des Tresors und eine Kopie der Einstellungsdatei. Das Archiv enthält damit die Zugangsdaten zu allen
Systemen samt dem Schlüssel dazu – es muss verschlüsselt sein; ``init_repo`` legt es so an, und ein
unverschlüsseltes Repository meldet die Seite der Sicherung. Die Einstellungen der Sicherung selbst (Repository,
Passphrase, SSH-Schlüssel) liegen im Ordner «sicherung» und gehen nie ins Archiv.
"""
import base64
import hashlib
import json
import logging
import os
import re
import secrets
import shlex
import shutil
import sqlite3
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone

from . import RELEASE, audit, config, db, tasks, vault

log = logging.getLogger("maschinist.backup")

DIR = config.BACKUP_DIR
STAGE = "sicherung/stand"            # bezogen auf den Datenordner; so heissen die Pfade auch im Archiv
PREFIX = "maschinist-"
STALE_DAYS = 2                       # ab so vielen Tagen ohne gelungene Sicherung warnt die Übersicht
# encryption: wie das Repository verschlüsselt ist, soweit bekannt (von «Prüfen» und «Anlegen»); 'none' = gar nicht
DEFAULTS = {"repo": "", "passphrase": "", "enabled": False, "hour": 3, "keep_daily": 14, "keep_weekly": 8,
            "keep_monthly": 24, "encryption": ""}


class BorgError(RuntimeError):
    """Borg ist gescheitert; der Text nennt den Grund in den Worten von Borg."""


class Invalid(ValueError):
    def __init__(self, key, **kw):
        super().__init__(key)
        self.key, self.kw = key, kw


# --------------------------------------------------------------------------- #
# Einstellungen
# --------------------------------------------------------------------------- #

def _private(path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def settings():
    try:
        stored = json.loads((DIR / "einstellungen.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        stored = {}
    return {key: stored.get(key, default) for key, default in DEFAULTS.items()}


def save_settings(values):
    current = settings()
    current.update({k: v for k, v in values.items() if k in DEFAULTS})
    path = _private(DIR / "einstellungen.json")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(current, fh, indent=1)
    return current


def parse_repo(text):
    """Prüft die Adresse des Repositorys. Gibt (Rechner, Port) zurück – oder None bei einem Ordner auf diesem Rechner."""
    text = (text or "").strip()
    # Benutzer und Rechner beginnen mit Buchstabe oder Ziffer: Nichts davon kann SSH als Schalter («-o…») lesen
    user, host = r"(?:[A-Za-z0-9_][A-Za-z0-9._\-]*@)?", r"([A-Za-z0-9][A-Za-z0-9.\-]*|\[[0-9A-Fa-f:]+\])"
    match = re.fullmatch(r"ssh://" + user + host + r"(?::(\d{1,5}))?/[^\s]*", text)
    if match:
        return match.group(1).strip("[]"), int(match.group(2) or 22)
    match = re.fullmatch(user + host + r":[^\s]+", text)        # benutzer@rechner:pfad
    if match and "://" not in text:
        return match.group(1).strip("[]"), 22
    if text.startswith("/") and not re.search(r"\s", text):
        return None
    raise Invalid("bak.err_repo")


def update(form):
    """Übernimmt das Formular der Einstellungen. Die Passphrase ändert sich nur, wenn eine eingetragen ist."""
    values = {"repo": (form.get("repo") or "").strip(), "enabled": form.get("enabled") == "1"}
    if values["repo"]:
        parse_repo(values["repo"])
    for key, low, high in (("hour", 0, 23), ("keep_daily", 1, 365), ("keep_weekly", 0, 520), ("keep_monthly", 0, 600)):
        try:
            values[key] = min(max(int(form.get(key, DEFAULTS[key])), low), high)
        except (TypeError, ValueError):
            values[key] = DEFAULTS[key]
    if form.get("passphrase"):
        values["passphrase"] = str(form.get("passphrase"))
    if values["repo"] != settings()["repo"]:
        values["encryption"] = ""
    return save_settings(values)


# --------------------------------------------------------------------------- #
# SSH: eigener Schlüssel, bekannte Rechner
# --------------------------------------------------------------------------- #

def _key():
    return DIR / "ssh" / "id_ed25519"


def _known_hosts():
    return DIR / "ssh" / "known_hosts"


def public_key():
    """Öffentlicher Schlüssel dieser Installation; beim ersten Aufruf entsteht das Schlüsselpaar."""
    key = _private(_key())
    if not key.exists():
        try:
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "maschinist", "-f", str(key)],
                           check=True, capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            return ""
    try:
        return key.with_suffix(".pub").read_text().strip()
    except OSError:
        return ""


def fingerprint(key_blob_b64):
    """Fingerabdruck eines öffentlichen Schlüssels, wie ihn «ssh-keygen -l» zeigt."""
    digest = hashlib.sha256(base64.b64decode(key_blob_b64)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def parse_scan(output):
    """Ausgabe von ssh-keyscan -> [{line, type, fingerprint}]"""
    found = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 3 and not line.startswith("#") and parts[1].startswith(("ssh-", "ecdsa-")):
            try:
                found.append({"line": " ".join(parts[:3]), "type": parts[1], "fingerprint": fingerprint(parts[2])})
            except ValueError:
                pass
    return found


def scan_host(repo):
    """Fragt den Rechner des Repositorys nach seinen Schlüsseln. Leere Liste bei einem Ordner auf diesem Rechner."""
    target = parse_repo(repo)
    if not target:
        return []
    host, port = target
    try:
        out = subprocess.run(["ssh-keyscan", "-T", "10", "-p", str(port), "-t", "ed25519,ecdsa,rsa", "--", host],
                             capture_output=True, text=True, timeout=40, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as exc:
        raise BorgError(str(exc))
    keys = parse_scan(out.stdout)
    if not keys:
        raise BorgError(reason(out.stderr) or "keine Antwort")
    return keys


def trust(lines):
    """Trägt die bestätigten Schlüssel des Rechners ein. Nur ihnen vertraut die Sicherung danach."""
    good = [k["line"] for k in parse_scan("\n".join(lines))]
    path = _private(_known_hosts())
    path.write_text("\n".join(good) + ("\n" if good else ""))
    path.chmod(0o600)
    return len(good)


def trusted():
    try:
        return parse_scan(_known_hosts().read_text())
    except OSError:
        return []


# --------------------------------------------------------------------------- #
# Borg aufrufen
# --------------------------------------------------------------------------- #

def binary():
    return config.BORG_BIN or shutil.which("borg") or ""


def version():
    if not binary():
        return ""
    try:
        out = subprocess.run([binary(), "--version"], capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
        return out.stdout.strip() if out.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _env(st, passphrase=None):
    rsh = ("ssh -F /dev/null -i {key} -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes "
           "-o UserKnownHostsFile={known} -o ConnectTimeout=20 -o ServerAliveInterval=30").format(
               key=shlex.quote(str(_key())), known=shlex.quote(str(_known_hosts())))
    env = {k: v for k, v in os.environ.items() if not k.startswith("BORG_") or k == "BORG_BIN"}
    env.update({
        "BORG_REPO": st["repo"],
        "BORG_PASSPHRASE": st["passphrase"] if passphrase is None else passphrase,
        "BORG_RSH": rsh,
        "BORG_BASE_DIR": str(DIR / "borg"),
        "BORG_RELOCATED_REPO_ACCESS_IS_OK": "no",
        "BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK": "no",
        "LC_ALL": "C.UTF-8",
    })
    return env


def reason(text, lines=3, limit=500):
    """Die letzten sprechenden Zeilen einer Fehlerausgabe – das, was Borg oder SSH als Grund nennt."""
    useful = [line.strip() for line in (text or "").splitlines() if line.strip() and not line.startswith(("Traceback", "  File "))]
    return " ".join(useful[-lines:])[-limit:]


def run(args, st=None, passphrase=None, timeout=300, cwd=None):
    """Ruft Borg auf und gibt dessen Ausgabe zurück. Wirft BorgError, wenn Borg nicht sauber fertig wird."""
    st = st or settings()
    if not binary():
        raise BorgError("Das Programm «borg» ist nicht installiert.")
    if not st["repo"]:
        raise BorgError("Es ist kein Repository eingetragen.")
    (DIR / "borg").mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        out = subprocess.run([binary()] + list(args), env=_env(st, passphrase), capture_output=True, text=True,
                             timeout=timeout, cwd=cwd, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise BorgError("Borg ist nach {} Sekunden nicht fertig geworden.".format(timeout))
    except OSError as exc:
        raise BorgError(str(exc))
    # 0 = gelungen, 1 = gelungen mit Warnungen. Alles andere ist ein Fehler – auch ein Borg, das von aussen
    # beendet wurde (Rückgabe unter 0): Dann ist nichts Vollständiges entstanden.
    if out.returncode not in (0, 1):
        ended = "Borg wurde von aussen beendet (Signal {}).".format(-out.returncode) if out.returncode < 0 else \
            "Borg meldet Fehler {}.".format(out.returncode)
        log.warning("borg %s: %s\n%s", args[0] if args else "", ended, out.stderr.strip()[-4000:])
        raise BorgError("{} {}".format(ended, reason(out.stderr)).strip())
    return out.stdout


def check():
    """Erreicht die Sicherung ihr Repository? Gibt dessen Angaben zurück oder wirft BorgError.

    Merkt sich dabei, wie das Repository verschlüsselt ist.
    """
    info = json.loads(run(["info", "--json"], timeout=90))
    mode = str((info.get("encryption") or {}).get("mode") or "")
    if mode:
        save_settings({"encryption": mode})
    return info


def init_repo():
    """Legt das Repository verschlüsselt an. Ohne eingetragene Passphrase entsteht eine zufällige."""
    st = settings()
    if not st["passphrase"]:
        st = save_settings({"passphrase": secrets.token_urlsafe(32)})
    run(["init", "--encryption=repokey-blake2"], st, timeout=180)
    save_settings({"encryption": "repokey-blake2"})


def key_export():
    """Der Schlüssel des Repositorys als Text – zusammen mit der Passphrase das, was man zum Wiederherstellen braucht."""
    return run(["key", "export"], timeout=90)


def archives(limit=30):
    data = json.loads(run(["list", "--json", "--last", str(limit)], timeout=120))
    found = [{"name": a["name"], "time": (a.get("time") or a.get("start") or "")[:19].replace("T", " ")}
             for a in data.get("archives", [])]
    return list(reversed(found))


# --------------------------------------------------------------------------- #
# Sichern
# --------------------------------------------------------------------------- #

_lock = threading.Lock()
running = {"kind": ""}               # welcher Lauf gerade läuft ('' = keiner)


def _copy_db(source, dest):
    """Kopiert eine SQLite-Datenbank Seite für Seite, auch während darin geschrieben wird."""
    src = sqlite3.connect(source, timeout=60)
    dst = sqlite3.connect(dest, timeout=60)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()


def _stage():
    """Hält den Stand fest, der ins Archiv geht: Datenbank, Schlüssel des Tresors, Einstellungsdatei, Fassung."""
    stage = config.DATA_DIR / STAGE
    shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir(mode=0o700, parents=True)
    _copy_db(config.DB_PATH, stage / "maschinist.db")
    for source, name in ((config.VAULT_KEY, "vault.key"), (config.ENV_FILE, "maschinist.env")):
        try:
            shutil.copyfile(source, stage / name)
            os.chmod(stage / name, 0o600)
        except OSError:
            pass          # noch kein Zugang gespeichert (kein Schlüssel); ohne Einstellungsdatei (Entwicklung)
    (stage / "info.json").write_text(json.dumps({
        "release": RELEASE, "schema": len(db.MIGRATIONS),
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")}))
    return stage


_names = {"last": ""}


def _archive_name():
    """Name des neuen Archivs aus der Uhrzeit (UTC). Zwei Läufe in derselben Sekunde bekämen denselben – dann warten."""
    while True:
        name = PREFIX + datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%S")
        if name != _names["last"]:
            _names["last"] = name
            return name
        time.sleep(0.2)


def _begin(kind, user_id):
    with db.get() as conn:
        return conn.execute("INSERT INTO backup_runs (kind, user_id) VALUES (?,?)", (kind, user_id)).lastrowid


def _finish(run_id, ok, archive="", size=None, message=""):
    with db.get() as conn:
        conn.execute("UPDATE backup_runs SET finished_at=datetime('now'), ok=?, archive=?, size=?, message=? WHERE id=?",
                     (1 if ok else 0, archive, size, message[:1000], run_id))
        who = conn.execute("SELECT u.id, u.username FROM backup_runs r JOIN users u ON u.id=r.user_id WHERE r.id=?",
                           (run_id,)).fetchone()
        audit.record(conn, "backup_run", who=dict(who) if who else None, detail=archive or message, ok=ok)


def backup_now(kind="manual", user_id=None):
    """Ein ganzer Lauf: Stand festhalten, Archiv anlegen, alte Archive ausdünnen. Gibt (gelungen, Meldung) zurück."""
    if not _lock.acquire(blocking=False):
        return False, "Es läuft schon eine Sicherung."
    running["kind"] = kind
    run_id = _begin(kind, user_id)
    try:
        st = settings()
        stage = _stage()
        name = _archive_name()
        out = run(["create", "--json", "--compression", "zstd,6", "::" + name, STAGE], st,
                  timeout=6 * 3600, cwd=config.DATA_DIR)
        try:
            size = json.loads(out)["archive"]["stats"]["original_size"]
        except (ValueError, KeyError, TypeError):
            size = None
        message = ""
        try:                                          # Ausdünnen darf scheitern, ohne dass die Sicherung als misslungen gilt
            run(["prune", "--glob-archives", PREFIX + "*", "--keep-daily", str(st["keep_daily"]),
                 "--keep-weekly", str(st["keep_weekly"]), "--keep-monthly", str(st["keep_monthly"])], st, timeout=3600)
            run(["compact"], st, timeout=3600)
        except BorgError as exc:
            message = "Gesichert, aber alte Archive liessen sich nicht ausdünnen: {}".format(exc)
        shutil.rmtree(stage, ignore_errors=True)
        _finish(run_id, True, name, size, message)
        return True, name
    except (BorgError, OSError, sqlite3.Error) as exc:
        log.warning("Sicherung misslungen: %s", exc)
        _finish(run_id, False, message=str(exc))
        return False, str(exc)
    finally:
        running["kind"] = ""
        _lock.release()


@tasks.handler("backup")
def _job(job, write):
    """«Jetzt sichern» läuft als Auftrag: Die Seite antwortet gleich, die Sicherung läuft daneben."""
    ok, message = backup_now("manual", job["user_id"])
    if not ok:
        raise tasks.Failed(message)
    return message


def start_in_background(conn, user):
    """Stellt eine Sicherung von Hand in die Warteschlange. False, wenn schon eine läuft oder wartet."""
    if running["kind"] or tasks.pending(conn, "backup"):
        return False
    tasks.submit(conn, "backup", user=user)
    return True


# --------------------------------------------------------------------------- #
# Wiederherstellen
# --------------------------------------------------------------------------- #

def restore(archive, user_id=None, who=None):
    """Holt Datenbank und Schlüssel des Tresors aus einem Archiv zurück. Der bisherige Stand bleibt als Kopie im
    Ordner «sicherung».

    Gibt die Angaben des Archivs zurück (Fassung, Zeitpunkt). Wirft BorgError oder Invalid.
    """
    if not re.fullmatch(r"[A-Za-z0-9][\w.:\-]*", archive or ""):
        raise Invalid("bak.err_archive")
    if not _lock.acquire(blocking=False):
        raise Invalid("bak.err_running")
    running["kind"] = "restore"
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    work = DIR / ("zurueck-" + stamp)
    try:
        work.mkdir(mode=0o700, parents=True)
        run(["extract", "::" + archive, STAGE], timeout=6 * 3600, cwd=work)
        source = work / STAGE / "maschinist.db"
        if not source.is_file():
            raise Invalid("bak.err_no_db")
        check_db = sqlite3.connect(source)
        try:
            intact = check_db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            schema = check_db.execute("PRAGMA user_version").fetchone()[0]
        except sqlite3.Error:
            intact, schema = False, 0
        finally:
            check_db.close()
        if not intact:
            raise Invalid("bak.err_damaged")
        if schema > len(db.MIGRATIONS):                # Sicherung einer neueren Fassung: Diese hier könnte sie nicht lesen
            raise Invalid("bak.err_newer")
        try:
            info = json.loads((work / STAGE / "info.json").read_text())
        except (OSError, ValueError):
            info = {}

        # 1. den bisherigen Stand beiseitelegen
        _copy_db(config.DB_PATH, DIR / "vor-wiederherstellung.db")
        # 2. den Schlüssel des Tresors tauschen: Die Zugangsdaten aus der Sicherung lassen sich nur mit ihm lesen.
        #    Zuerst der Schlüssel, dann die Datenbank – scheitert er, ist an der Datenbank noch nichts geändert.
        key_copy, key_before = work / STAGE / "vault.key", DIR / "vault.key.vor-wiederherstellung"
        key_before.unlink(missing_ok=True)
        try:
            if config.VAULT_KEY.exists():
                shutil.copyfile(config.VAULT_KEY, key_before)
                os.chmod(key_before, 0o600)
            if key_copy.is_file():
                fresh = config.VAULT_KEY.with_name(config.VAULT_KEY.name + ".neu")
                shutil.copyfile(key_copy, fresh)
                os.chmod(fresh, 0o600)
                os.replace(fresh, config.VAULT_KEY)
        except OSError as exc:
            raise Invalid("bak.err_vault_key", reason=str(exc))
        # 3. die Datenbank überschreiben – über SQLite selbst, damit offene Verbindungen nichts Halbes sehen
        try:
            _copy_db(source, config.DB_PATH)
            db.init()                                  # eine ältere Sicherung auf den heutigen Stand der Tabellen heben
        except BaseException:
            if key_before.exists():                    # der alte Schlüssel gehört zur alten Datenbank
                shutil.copyfile(key_before, config.VAULT_KEY)
            raise
        finally:
            vault.reload()
        # 4. die Einstellungsdatei aus der Sicherung zum Nachsehen bereitlegen (der Dienst darf /etc nicht schreiben)
        env_copy = work / STAGE / "maschinist.env"
        if env_copy.is_file():
            shutil.copyfile(env_copy, DIR / "maschinist.env.aus-sicherung")
        with db.get() as conn:
            known = conn.execute("SELECT 1 FROM users WHERE id=?", (user_id,)).fetchone() if user_id else None
            conn.execute("INSERT INTO backup_runs (kind, finished_at, ok, archive, user_id) VALUES "
                         "('restore', datetime('now'), 1, ?, ?)", (archive, user_id if known else None))
            # ins Protokoll des wiederhergestellten Standes; wer es war, sagt der Name von heute
            audit.record(conn, "backup_restore", who=who, detail=archive)
        return info
    finally:
        shutil.rmtree(work, ignore_errors=True)
        running["kind"] = ""
        _lock.release()


# --------------------------------------------------------------------------- #
# Stand und täglicher Lauf
# --------------------------------------------------------------------------- #

def configured(st=None):
    st = st or settings()
    return bool(st["repo"] and st["passphrase"])


def status(conn):
    """Für Übersicht und Seite: eingerichtet? letzter gelungener Lauf? überfällig?"""
    st = settings()
    last_ok = conn.execute("SELECT finished_at, archive, size FROM backup_runs WHERE ok=1 AND kind<>'restore' "
                           "ORDER BY id DESC LIMIT 1").fetchone()
    last = conn.execute("SELECT kind, started_at, finished_at, ok, message FROM backup_runs ORDER BY id DESC LIMIT 1").fetchone()
    limit = (datetime.now(timezone.utc) - timedelta(days=STALE_DAYS)).strftime("%Y-%m-%d %H:%M:%S")
    return {"configured": configured(st), "enabled": st["enabled"], "running": running["kind"],
            "unencrypted": st["encryption"] == "none",
            "last_ok": dict(last_ok) if last_ok else None, "last": dict(last) if last else None,
            "stale": configured(st) and (not last_ok or last_ok["finished_at"] < limit)}


def runs(conn, limit=15):
    return [dict(r) for r in conn.execute(
        "SELECT r.*, u.username FROM backup_runs r LEFT JOIN users u ON u.id=r.user_id ORDER BY r.id DESC LIMIT ?", (limit,))]


def due(now=None):
    """Ist die tägliche Sicherung fällig? Ab der eingestellten Stunde, wenn heute noch keine versucht wurde."""
    st = settings()
    if not (st["enabled"] and configured(st)) or running["kind"]:
        return False
    now = now or datetime.now()
    if now.hour < st["hour"]:
        return False
    # Die Datenbank führt die Zeit in UTC; verglichen wird der Beginn des heutigen Tages hier
    start = now.replace(hour=0, minute=0, second=0, microsecond=0).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    with db.get() as conn:
        return not conn.execute("SELECT 1 FROM backup_runs WHERE kind='auto' AND started_at>=?", (start,)).fetchone()


@tasks.every(60, "sicherung")
def tick():
    """Jede Minute: Ist die tägliche Sicherung fällig, läuft sie."""
    if due():
        backup_now("auto")
