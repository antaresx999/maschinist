"""Anwendungen: Was auf einem System läuft und antworten soll.

Eine Anwendung gehört zu einem System und hat bis zu zwei Prüfungen:

- ihren **Dienst** bei systemd – gelesen über SSH wie alles andere vom Server: läuft er, seit wann, wie viel
  Arbeitsspeicher belegt er, wie oft ist er neu gestartet;
- ihre **Adresse** – Maschinist ruft sie selbst auf und prüft Status, einen erwarteten Text, die Antwortzeit und wie
  lange das Zertifikat noch gilt.

Schalten (starten, stoppen, neu starten, neu laden) und das Protokoll lesen kann Maschinist nur bei Diensten, die der
Server dafür freigibt: Sein Administrator trägt sie in ``/etc/maschinist/dienste`` ein. Was dort nicht steht, fasst
das Programm auf dem Server nicht an – was auch immer Maschinist verlangt.
"""
import http.client
import json
import re
import ssl
import threading
import time
import urllib.parse

from cryptography import x509

from . import RELEASE, db, hosts, metrics, modules, ssh, systems, tasks, vault, watch

ACTIONS = ("start", "stop", "restart", "reload")
URL = re.compile(r"https?://[^\s/]+(/[^\s]*)?")
HTTP_WAIT = 10                  # Sekunden, die die Adresse für ihre Antwort hat
BODY_MAX = 65536                # so viel von der Antwort liest Maschinist für den erwarteten Text
CERT_WARN = 14                  # Tage: Läuft das Zertifikat früher ab, fällt es auf
LOG_LINES = 200
NAME_MAX, TEXT_MAX = 60, 200
UNITS_MAX = 20                  # so viele Dienste fragt Maschinist in einem Aufruf ab
EXTRAS_MAX = 20                 # so viele Dateien und so viele Aktionen hat eine Anwendung höchstens
PATH_MAX, LABEL_MAX = 400, 60
# Dieser Befehl steht in der Anleitung zum Freigeben einer Aktion, an der Stelle des echten. Steht er so auf dem Server,
# hat jemand die Zeile kopiert, ohne ihn zu ersetzen – eine solche Aktion löst Maschinist nicht aus.
PLACEHOLDER = "/pfad/zum/befehl"

_lock = threading.Lock()
_busy = set()


class Invalid(ValueError):
    def __init__(self, key, **kw):
        super().__init__(key)
        self.key, self.kw = key, kw


# --------------------------------------------------------------------------- #
# Anlegen und ändern
# --------------------------------------------------------------------------- #

def save(conn, app_id, form):
    """Legt eine Anwendung an (``app_id`` None) oder ändert sie; gibt ihre Nummer zurück."""
    name = " ".join(str(form.get("name") or "").split())
    if not name or len(name) > NAME_MAX:
        raise Invalid("app.err_name")
    system_id = systems._int(form.get("system_id"))
    if not system_id or not systems.system(conn, system_id):
        raise Invalid("app.err_system")
    unit = str(form.get("unit") or "").strip()
    if unit and "." not in unit:
        unit += ".service"              # «nginx» meint «nginx.service»
    if unit and not ssh.UNIT.fullmatch(unit):
        raise Invalid("app.err_unit")
    url = str(form.get("url") or "").strip()
    if url and (not URL.fullmatch(url) or len(url) > 500):
        raise Invalid("app.err_url")
    if not unit and not url:
        raise Invalid("app.err_nothing")
    files, actions = parse_files(form.get("files")), parse_actions(form.get("actions"))
    roles = []          # welche ihrer Aktionen die Anwendung aktualisiert und welche prüft, ob ein Update bereitsteht
    for field in ("update_action", "check_action"):
        role = str(form.get(field) or "").strip()
        if role and role not in [action for action, _ in actions]:
            raise Invalid("app.err_role", name=role[:40])
        roles.append(role)
    values = (system_id, name, unit, url, str(form.get("expect_text") or "").strip()[:TEXT_MAX], 1 if form.get("verify") == "1" else 0,
              str(form.get("note") or "").strip()[:2000], roles[0], roles[1])
    before = get(conn, app_id) if app_id else None
    if conn.execute("SELECT 1 FROM apps WHERE name=? AND id IS NOT ?", (name, app_id)).fetchone():
        raise Invalid("app.err_exists", name=name)
    if app_id is None:
        app_id = conn.execute("INSERT INTO apps (system_id, name, unit, url, expect_text, verify, note, update_action, check_action) "
                              "VALUES (?,?,?,?,?,?,?,?,?)", values).lastrowid
    else:
        conn.execute("UPDATE apps SET system_id=?, name=?, unit=?, url=?, expect_text=?, verify=?, note=?, update_action=?, check_action=? "
                     "WHERE id=?", values + (app_id,))
        if before and (before["check_action"], before["system_id"]) != (roles[1], system_id):     # die Prüfung galt einer anderen Aktion
            conn.execute("DELETE FROM app_updates WHERE app_id=?", (app_id,))
        if before and (before["name"], before["system_id"]) != (name, system_id):     # unter dem alten Namen offene Störungen enden
            watch.close_key(conn, before["system_id"], watch.APP_KINDS, before["name"])
        conn.execute("DELETE FROM app_state WHERE app_id=?", (app_id,))               # der Stand gehörte zu den alten Angaben
    # Dateien und Aktionen: Was bleibt, behält seine Nummer – und eine Datei damit ihre Fassungen
    if before and before["system_id"] != system_id:     # auf einem anderen System ist es eine andere Datei
        conn.execute("DELETE FROM app_files WHERE app_id=?", (app_id,))
    have = {r["path"] for r in db.all_(conn, "SELECT path FROM app_files WHERE app_id=?", (app_id,))}
    for path in have - set(files):
        conn.execute("DELETE FROM app_files WHERE app_id=? AND path=?", (app_id, path))
    for path in files:
        if path not in have:
            conn.execute("INSERT INTO app_files (app_id, path) VALUES (?,?)", (app_id, path))
    conn.execute("DELETE FROM app_actions WHERE app_id=?", (app_id,))
    conn.executemany("INSERT INTO app_actions (app_id, name, label) VALUES (?,?,?)", [(app_id, name, label) for name, label in actions])
    return app_id


def parse_files(text):
    """Die Dateien einer Anwendung aus dem Formular: je Zeile ein ganzer Pfad. Wirft ``Invalid``."""
    found = []
    for line in str(text or "").splitlines():
        path = line.strip()
        if not path or path in found:
            continue
        if not ssh.FILE.fullmatch(path) or len(path) > PATH_MAX:
            raise Invalid("app.err_file", path=path[:80])
        found.append(path)
    if len(found) > EXTRAS_MAX:
        raise Invalid("app.err_many", n=EXTRAS_MAX)
    return found


def parse_actions(text):
    """Die Aktionen einer Anwendung aus dem Formular: je Zeile «name» oder «name | Bezeichnung» -> [(name, label)]."""
    found = {}
    for line in str(text or "").splitlines():
        name, _, label = (part.strip() for part in line.partition("|"))
        if not name and not label:
            continue
        if not ssh.ACTION.fullmatch(name) or name in found:
            raise Invalid("app.err_action", name=name[:40])
        found[name] = " ".join(label.split())[:LABEL_MAX] or name
    if len(found) > EXTRAS_MAX:
        raise Invalid("app.err_many", n=EXTRAS_MAX)
    return list(found.items())


def files(conn, app_id):
    """Die Dateien einer Anwendung, je mit der Zahl ihrer Fassungen und wann die jüngste entstand."""
    return db.all_(conn, "SELECT f.*, (SELECT COUNT(*) FROM app_file_versions v WHERE v.file_id=f.id) AS versions, "
                         "(SELECT MAX(created_at) FROM app_file_versions v WHERE v.file_id=f.id) AS last_at "
                         "FROM app_files f WHERE f.app_id=? ORDER BY f.path", (app_id,))


def actions(conn, app_id):
    return db.all_(conn, "SELECT * FROM app_actions WHERE app_id=? ORDER BY id", (app_id,))


def releases(conn, system_id):
    """Was der Server freigegeben hat, wie zuletzt gelesen: {"checked_at", "error", "lists", "files", "actions"}.
    ``lists`` nennt je Liste 'ok', 'fehlt' oder 'unsicher'; ``actions`` ist Name -> Befehl."""
    row = db.one(conn, "SELECT * FROM app_releases WHERE system_id=?", (system_id,))
    data = json.loads(row["data"] or "{}") if row else {}
    return {"checked_at": row["checked_at"] if row else None, "error": row["error"] if row else "",
            "lists": data.get("lists", {}), "files": data.get("files", []), "actions": data.get("actions", {})}


def parse_releases(text):
    """Ausgabe des Auftrags «freigaben» -> {"lists": …, "files": […], "actions": {Name: Befehl}}."""
    lines = [line.rstrip("\r") for line in (text or "").splitlines()]
    head = hosts.HEAD.fullmatch(lines[0].strip()) if lines else None
    if not head or head.group(2) != "freigaben" or "[ende]" not in lines:
        raise ssh.SshError("Die Antwort des Servers ist unvollständig.", "script")
    found, section = {"lists": {}, "files": [], "actions": {}}, ""
    for line in lines[1:]:
        if line in ("[listen]", "[dateien]", "[aktionen]"):
            section = line
        elif line == "[ende]":
            break
        elif section == "[dateien]" and ssh.FILE.fullmatch(line):
            found["files"].append(line)
        elif section in ("[listen]", "[aktionen]") and "=" in line:
            key, _, value = line.partition("=")
            if section == "[listen]":
                found["lists"][key] = value
            elif ssh.ACTION.fullmatch(key):
                found["actions"][key] = value[:500]
    return found


def _read_releases(system_id):
    """Fragt den Server, was er freigegeben hat, und hält es fest – nur, wenn eine Anwendung dort Dateien oder Aktionen hat
    und der Server den Auftrag kennt."""
    with db.get() as conn:
        wanted = conn.execute("SELECT EXISTS (SELECT 1 FROM app_files f JOIN apps a ON a.id=f.app_id WHERE a.system_id=?) OR "
                              "EXISTS (SELECT 1 FROM app_actions c JOIN apps a ON a.id=c.app_id WHERE a.system_id=?)", (system_id, system_id)).fetchone()[0]
        host = hosts.state(conn, system_id)
    if not wanted or not host or not host["read"] or host["data"].get("script", 1) < hosts.RELEASES_SINCE:
        return
    data, error = {}, ""
    try:
        data = parse_releases(_ssh(system_id, "freigaben", None))
    except ssh.SshError as exc:
        error = "{}{}".format("[{}] ".format(exc.cause) if exc.cause else "", exc)[:300]
    with db.get() as conn:
        if conn.execute("SELECT 1 FROM systems WHERE id=?", (system_id,)).fetchone():
            conn.execute("INSERT INTO app_releases (system_id, data, error) VALUES (?,?,?) ON CONFLICT(system_id) DO UPDATE SET "
                         "checked_at=datetime('now'), data=excluded.data, error=excluded.error", (system_id, json.dumps(data), error))


def delete(conn, app_id):
    row = get(conn, app_id)
    if row:
        watch.close_key(conn, row["system_id"], watch.APP_KINDS, row["name"])
        conn.execute("DELETE FROM apps WHERE id=?", (app_id,))


# --------------------------------------------------------------------------- #
# Prüfen
# --------------------------------------------------------------------------- #

def parse_units(text):
    """Ausgabe des Auftrags «dienste» -> {Dienst: {"frei": bool, "active": …, "sub": …, …}}."""
    lines = [line.rstrip("\r") for line in (text or "").splitlines()]
    head = hosts.HEAD.fullmatch(lines[0].strip()) if lines else None
    if not head or head.group(2) != "dienste" or "[ende]" not in lines:
        raise ssh.SshError("Die Antwort des Servers ist unvollständig.", "script")
    found, current = {}, None
    for line in lines[1:]:
        match = re.fullmatch(r"\[dienst (\S+)\]", line.strip())
        if match:
            current = found.setdefault(match.group(1), {})
        elif line.strip() == "[ende]":
            break
        elif current is not None and "=" in line:
            key, _, value = line.partition("=")
            current[key.strip()] = value.strip()
    return {unit: _unit(raw) for unit, raw in found.items()}


def _number(text):
    return int(text) if str(text or "").isdigit() else None


def _unit(raw):
    since = re.fullmatch(r"@(\d+)", raw.get("ActiveEnterTimestamp", ""))
    memory = _number(raw.get("MemoryCurrent"))
    if memory is not None and memory >= 2 ** 62:        # «unbegrenzt» oder «nicht gemessen» steht als riesige Zahl da
        memory = None
    cpu = _number(raw.get("CPUUsageNSec"))
    return {"frei": raw.get("frei") == "1", "load": raw.get("LoadState", ""), "active": raw.get("ActiveState", ""),
            "sub": raw.get("SubState", ""), "result": raw.get("Result", ""), "pid": _number(raw.get("MainPID")) or None,
            "memory": memory // 1024 if memory is not None else None,                  # KiB, wie alle Grössen vom Server
            "cpu_seconds": cpu // 10 ** 9 if cpu is not None and cpu < 2 ** 62 else None,
            "restarts": _number(raw.get("NRestarts")), "since": int(since.group(1)) if since else None,
            "enabled": raw.get("UnitFileState", ""), "description": raw.get("Description", "")[:200],
            # kann der Dienst seine Einstellungen neu lesen, ohne anzuhalten? Sagt der Server nichts dazu, bleibt es angeboten
            "can_reload": raw.get("CanReload", "") != "no"}


def check_http(url, expect_text="", verify=True):
    """Ruft die Adresse auf: {"ok", "status", "ms", "error", "cert_days"}. Einer Weiterleitung folgt Maschinist nicht –
    sie gilt als Antwort. ``error`` nennt, was nicht stimmt: 'status', 'text' oder die Meldung der Verbindung."""
    parts = urllib.parse.urlsplit(url)
    secure = parts.scheme == "https"
    context = None
    if secure:
        context = ssl.create_default_context()
        if not verify:                  # eigener Dienst mit selbst ausgestelltem Zertifikat
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    found = {"ok": False, "status": None, "ms": None, "error": "", "cert_days": None}
    began = time.monotonic()
    connection = None
    try:
        factory = http.client.HTTPSConnection if secure else http.client.HTTPConnection
        connection = factory(parts.hostname, parts.port, timeout=HTTP_WAIT, **({"context": context} if secure else {}))
        path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        connection.request("GET", path, headers={"User-Agent": "Maschinist/{}".format(RELEASE), "Accept": "*/*"})
        if secure and connection.sock:      # jetzt, solange die Verbindung steht: Nach der Antwort kann sie schon zu sein
            try:
                der = connection.sock.getpeercert(binary_form=True)
                until = x509.load_der_x509_certificate(der).not_valid_after_utc if der else None
                found["cert_days"] = int((until.timestamp() - time.time()) // 86400) if until else None
            except (ValueError, ssl.SSLError):
                pass
        response = connection.getresponse()
        body = response.read(BODY_MAX)
        found["status"], found["ms"] = response.status, int((time.monotonic() - began) * 1000)
        if not 200 <= response.status < 400:
            found["error"] = "status"
        elif expect_text and expect_text not in body.decode("utf-8", "replace"):
            found["error"] = "text"
        else:
            found["ok"] = True
    except ssl.SSLCertVerificationError as exc:
        found["error"] = "Zertifikat: {}".format(exc.verify_message or exc.reason or exc)[:300]
    except (http.client.HTTPException, OSError, ValueError) as exc:
        found["error"] = (str(exc) or exc.__class__.__name__)[:300]
    finally:
        if connection:
            connection.close()
    return found


def _ssh(system_id, verb, arg, timeout=ssh.TIMEOUT, data=None):
    """Ein Auftrag an das Programm auf dem Server; gibt die rohe Antwort zurück. Wirft ``ssh.SshError``."""
    with db.get() as conn:
        access = systems.accesses(conn, system_id).get("ssh")
        if not access:
            raise ssh.SshError("Für dieses System gibt es keinen Zugang über SSH.", "noaccess")
        access["options"] = access["opts"]
        try:
            private = ssh.keypair(conn)[0]
        except vault.VaultError as exc:
            raise ssh.SshError(str(exc))
    return ssh.run(access, private, verb, arg, timeout=timeout, data=data)


def poll_system(system_id):
    """Prüft alle Anwendungen eines Systems: ihre Dienste in einem Aufruf über SSH, ihre Adressen einzeln.
    Gibt zurück, wie viele geprüft wurden (None: es läuft schon eine Prüfung)."""
    with _lock:
        if system_id in _busy:
            return None
        _busy.add(system_id)
    try:
        with db.get() as conn:
            rows = db.all_(conn, "SELECT * FROM apps WHERE system_id=? ORDER BY id", (system_id,))
        units = sorted({r["unit"] for r in rows if r["unit"]})[:UNITS_MAX]
        states, unit_error = {}, ""
        if units:
            try:
                states = parse_units(_ssh(system_id, "dienste", " ".join(units)))
            except ssh.SshError as exc:
                unit_error = "{}{}".format("[{}] ".format(exc.cause) if exc.cause else "", exc)[:300]
        answers = {r["id"]: check_http(r["url"], r["expect_text"], bool(r["verify"])) for r in rows if r["url"]}
        with db.get() as conn:
            values = {}
            for row in rows:
                if not conn.execute("SELECT 1 FROM apps WHERE id=?", (row["id"],)).fetchone():
                    continue                # inzwischen gelöscht
                unit, answer = states.get(row["unit"], {}) if row["unit"] else {}, answers.get(row["id"], {})
                conn.execute("INSERT INTO app_state (app_id, unit, unit_error, http) VALUES (?,?,?,?) ON CONFLICT(app_id) DO UPDATE SET "
                             "checked_at=datetime('now'), unit=excluded.unit, unit_error=excluded.unit_error, http=excluded.http",
                             (row["id"], json.dumps(unit), unit_error if row["unit"] else "", json.dumps(answer)))
                if answer.get("ms") is not None:
                    values["app:{}:ms".format(row["id"])] = answer["ms"]
                if unit.get("memory") is not None:
                    values["app:{}:mem".format(row["id"])] = round(unit["memory"] / 1024, 1)        # MiB
                _evaluate(conn, get(conn, row["id"]))
            metrics.store(conn, system_id, values)
        _read_releases(system_id)
        return len(rows)
    finally:
        with _lock:
            _busy.discard(system_id)


def _evaluate(conn, entry):
    """Aus dem Stand einer Anwendung werden Störungen – je Anwendung eine je Regel."""
    if not entry or not entry["checked_at"]:
        return
    system_id, key = entry["system_id"], entry["name"]
    if entry["unit"] and not entry["unit_error"]:       # antwortet der Server nicht, meldet das die Regel für den Server
        state = entry["unit_state"]
        bad = state.get("active") not in ("active", "reloading")
        watch.observe(conn, system_id, "app_unit", bad, "{} {}".format(entry["unit"], state.get("active") or "?"), key=key)
    if entry["url"]:
        answer = entry["http"]
        watch.observe(conn, system_id, "app_http", not answer.get("ok"), http_reason(answer), key=key)
        days = answer.get("cert_days")
        watch.observe(conn, system_id, "app_cert", days is not None and days < CERT_WARN, "{} d".format(days) if days is not None else "", key=key)


def http_reason(answer):
    """Was an der Antwort nicht stimmt, sprachneutral – für die Störung."""
    if answer.get("ok"):
        return ""
    if answer.get("error") in ("status", "text"):
        return "HTTP {}{}".format(answer.get("status"), ", Text fehlt" if answer["error"] == "text" else "")
    return answer.get("error") or "?"


def poll_all():
    with db.get() as conn:
        ids = [r[0] for r in conn.execute("SELECT DISTINCT system_id FROM apps ORDER BY system_id")]
    for system_id in ids:
        tasks.spawn(poll_system, system_id)
    return ids


tasks.every(60, "anwendungen")(poll_all)


# --------------------------------------------------------------------------- #
# Eingreifen
# --------------------------------------------------------------------------- #

def _reply(text, verb):
    from . import updates           # hier, weil updates seinerseits hosts braucht und apps beim Start früh geladen wird
    return updates.parse_reply(text, verb)


def act(entry, action):
    """Schaltet den Dienst der Anwendung. Gibt (gelungen, Meldung) zurück; wirft ``ssh.SshError`` – mit ``cause``
    'unlisted', wenn der Server den Dienst nicht freigegeben hat."""
    if action not in ACTIONS or not entry["unit"]:
        raise ValueError(action)
    head, output = _reply(_ssh(entry["system_id"], "app", "{} {}".format(action, entry["unit"]), timeout=120), "app")
    state = head.get("zustand", "")
    wanted = ("inactive", "failed") if action == "stop" else ("active", "activating", "reloading")
    ok = head.get("rueckgabe") == "0" and state in wanted
    return ok, (output.strip().splitlines() or [""])[-1][:300] or state


def log(entry, lines=LOG_LINES):
    """Die letzten Zeilen des Protokolls des Dienstes. Wirft ``ssh.SshError``."""
    if not entry["unit"]:
        raise ValueError("kein Dienst")
    return _reply(_ssh(entry["system_id"], "protokoll", "{} {}".format(entry["unit"], min(max(int(lines), 1), 500)), timeout=60), "protokoll")[1]


# --------------------------------------------------------------------------- #
# Für die Seiten
# --------------------------------------------------------------------------- #

SELECT = ("SELECT a.*, s.name AS system_name, st.checked_at, st.unit AS unit_json, st.unit_error, st.http AS http_json, "
          "strftime('%s','now') - strftime('%s', st.checked_at) AS age, "
          "EXISTS (SELECT 1 FROM accesses x WHERE x.system_id=a.system_id AND x.kind='ssh') AS has_ssh, "
          "up.checked_at AS update_checked_at, up.available AS update_available, up.detail AS update_detail "
          "FROM apps a JOIN systems s ON s.id=a.system_id LEFT JOIN app_state st ON st.app_id=a.id "
          "LEFT JOIN app_updates up ON up.app_id=a.id ")


def _shape(row):
    row["unit_state"] = json.loads(row.pop("unit_json") or "{}")
    row["http"] = json.loads(row.pop("http_json") or "{}")
    row["unit_error"] = row["unit_error"] or ""
    state, answer = row["unit_state"], row["http"]
    row["released"] = bool(state.get("frei"))
    row["running"] = state.get("active") in ("active", "reloading")
    row["stale"] = bool(row["checked_at"]) and row["age"] is not None and row["age"] > 300
    cert = answer.get("cert_days")
    if not row["checked_at"]:
        row["level"] = "pending"
    elif (row["unit"] and state and not row["running"]) or (row["url"] and not answer.get("ok")):
        row["level"] = "critical"
    elif row["unit"] and (row["unit_error"] or not state):
        row["level"] = "unknown"        # der Server hat über den Dienst nichts gesagt
    elif cert is not None and cert < CERT_WARN:
        row["level"] = "warning"
    else:
        row["level"] = "ok"
    return row


def overview(conn):
    return [_shape(r) for r in db.all_(conn, SELECT + "ORDER BY s.name COLLATE NOCASE, a.name COLLATE NOCASE")]


def get(conn, app_id):
    row = db.one(conn, SELECT + "WHERE a.id=?", (app_id,))
    return _shape(row) if row else None


def counts(conn):
    entries = overview(conn)
    return {"total": len(entries), "down": sum(1 for e in entries if e["level"] == "critical"),
            "trouble": sum(1 for e in entries if e["level"] in ("warning", "unknown"))}


def _summary(conn, user, t):
    found = counts(conn)
    figures = [(t("app.sum_total"), found["total"])]
    if found["down"]:
        figures.append((t("app.sum_down"), found["down"]))
    if found["trouble"]:
        figures.append((t("app.sum_trouble"), found["trouble"]))
    return figures


modules.SUMMARIES["anwendungen"] = _summary
