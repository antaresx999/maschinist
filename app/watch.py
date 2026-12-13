"""Watchdog: aus dem Stand der Systeme werden Störungen.

Eine Regel prüft einen Zustand (der BMC antwortet nicht, der Server gilt als kritisch, ein Port ist zu). Sie schlägt
erst an, wenn der Zustand mehrere Messungen in Folge anhält – eine einzelne verlorene Antwort ist keine Störung. Dann
entsteht eine Störung und, über ``notify``, eine Meldung. Ist der Zustand wieder gut, endet die Störung, ebenfalls
erst nach mehreren guten Messungen in Folge.

Während einer Wartung (``systems.maintenance_until``) entstehen Störungen weiter – sie sind zu sehen –, aber es geht
keine Meldung hinaus, auch nicht bei ihrem Ende.

Dazu zwei Dinge, die zum Wachen gehören: die **Schwellen**, ab denen eine Platte, der Arbeitsspeicher oder die Last
eines Servers auffällt, und das **Lebenszeichen** – Maschinist ruft regelmässig eine fremde Adresse auf, die Alarm
schlägt, wenn der Aufruf ausbleibt. So fällt auf, wenn Maschinist selbst ausfällt.
"""
import re
import urllib.error
import urllib.request

from . import RELEASE, db, notify, tasks

# Die Regeln und ihre Vorgaben. module: wessen Recht eine Störung sichtbar macht; keyed: eine Störung je Schlüssel (Port)
KINDS = {
    "bmc_down": {"enabled": True, "after": 3, "severity": "critical", "module": "ipmi"},
    "bmc_denied": {"enabled": True, "after": 1, "severity": "warning", "module": "ipmi"},
    "health_critical": {"enabled": True, "after": 2, "severity": "critical", "module": "ipmi"},
    "health_warning": {"enabled": True, "after": 3, "severity": "warning", "module": "ipmi"},
    "power_off": {"enabled": False, "after": 2, "severity": "warning", "module": "ipmi"},
    "ping_down": {"enabled": True, "after": 3, "severity": "critical", "module": "systeme"},
    "port_down": {"enabled": True, "after": 3, "severity": "critical", "module": "systeme"},
    "snmp_down": {"enabled": True, "after": 3, "severity": "critical", "module": "systeme"},
    "snmp_denied": {"enabled": True, "after": 1, "severity": "warning", "module": "systeme"},
    "snmp_critical": {"enabled": True, "after": 2, "severity": "critical", "module": "systeme"},
    "snmp_warning": {"enabled": True, "after": 3, "severity": "warning", "module": "systeme"},
    # Linux-Server über SSH (E10)
    "host_down": {"enabled": True, "after": 3, "severity": "critical", "module": "systeme"},
    "host_denied": {"enabled": True, "after": 1, "severity": "warning", "module": "systeme"},
    "host_critical": {"enabled": True, "after": 2, "severity": "critical", "module": "systeme"},
    "host_warning": {"enabled": True, "after": 3, "severity": "warning", "module": "systeme"},
    "host_reboot": {"enabled": False, "after": 1, "severity": "warning", "module": "systeme"},
    "host_security": {"enabled": False, "after": 1, "severity": "warning", "module": "systeme"},
    # Anwendungen (E11): je Anwendung eine Störung (Schlüssel: ihr Name)
    "app_unit": {"enabled": True, "after": 2, "severity": "critical", "module": "anwendungen"},
    "app_http": {"enabled": True, "after": 2, "severity": "critical", "module": "anwendungen"},
    "app_cert": {"enabled": True, "after": 1, "severity": "warning", "module": "anwendungen"},
}
APP_KINDS = ("app_unit", "app_http", "app_cert")
HOST_KINDS = ("host_down", "host_denied", "host_critical", "host_warning", "host_reboot", "host_security")
# Schwellen und ihre Vorgaben: Platte (Prozent belegt) auffällig und kritisch; Arbeitsspeicher (Prozent belegt) und
# Last je Prozessor über fünf Minuten – beide ab Werk aus (0), weil sie von Server zu Server Verschiedenes bedeuten.
LIMITS = {"disk_warn": 90, "disk_crit": 97, "mem_warn": 0, "load_warn": 0}
HEARTBEAT_WAIT = 10         # Sekunden, die der Aufruf des Lebenszeichens dauern darf
BMC_KINDS = ("bmc_down", "bmc_denied", "health_critical", "health_warning", "power_off")
SEVERITIES = ("warning", "critical")
CLEAR_AFTER = 2             # so viele gute Messungen in Folge beenden eine Störung
AFTER_MAX = 30


def rules(conn):
    """Die Regeln, wie sie gelten: Vorgabe, überschrieben von dem, was gespeichert ist."""
    found = {kind: dict(spec) for kind, spec in KINDS.items()}
    for row in conn.execute("SELECT kind, enabled, after, severity FROM watch_rules"):
        if row["kind"] in found:
            found[row["kind"]].update(enabled=bool(row["enabled"]), after=row["after"], severity=row["severity"])
    return found


def save_rules(conn, form):
    """Übernimmt das Formular der Regeln: je Regel eingeschaltet, Zahl der Messungen, Schwere."""
    for kind, spec in KINDS.items():
        try:
            after = min(max(int(form.get("after_" + kind, spec["after"])), 1), AFTER_MAX)
        except (TypeError, ValueError):
            after = spec["after"]
        severity = form.get("severity_" + kind)
        conn.execute("INSERT OR REPLACE INTO watch_rules (kind, enabled, after, severity) VALUES (?,?,?,?)",
                     (kind, 1 if form.get("enabled_" + kind) == "1" else 0, after,
                      severity if severity in SEVERITIES else spec["severity"]))


def in_maintenance(conn, system_id):
    row = conn.execute("SELECT maintenance_until > datetime('now') FROM systems WHERE id=?", (system_id,)).fetchone()
    return bool(row and row[0])


def _open(conn, system_id, kind, key):
    return conn.execute("SELECT id, silent FROM incidents WHERE system_id=? AND kind=? AND key=? AND closed_at IS NULL",
                        (system_id, kind, key)).fetchone()


def observe(conn, system_id, kind, bad, detail="", key=""):
    """Eine Messung zu einer Regel. Gibt ('opened' | 'closed', Nummer der Störung) zurück oder None."""
    rule = rules(conn)[kind]
    conn.execute("INSERT OR IGNORE INTO watch_state (system_id, kind, key) VALUES (?,?,?)", (system_id, kind, key))
    if bad:
        conn.execute("UPDATE watch_state SET bad=bad+1, good=0 WHERE system_id=? AND kind=? AND key=?", (system_id, kind, key))
    else:
        conn.execute("UPDATE watch_state SET good=good+1, bad=0 WHERE system_id=? AND kind=? AND key=?", (system_id, kind, key))
    count = conn.execute("SELECT bad, good FROM watch_state WHERE system_id=? AND kind=? AND key=?", (system_id, kind, key)).fetchone()
    current = _open(conn, system_id, kind, key)
    if bad and current and not rule["enabled"]:     # die Regel ist inzwischen ausgeschaltet: Ihre Störung endet, auch wenn der Zustand anhält
        return "closed", close(conn, current["id"])
    if bad and current:
        conn.execute("UPDATE incidents SET seen_at=datetime('now'), detail=? WHERE id=?", (str(detail)[:500], current["id"]))
        return None
    if bad and rule["enabled"] and count["bad"] >= rule["after"]:
        name = conn.execute("SELECT name FROM systems WHERE id=?", (system_id,)).fetchone()
        silent = in_maintenance(conn, system_id)
        incident_id = conn.execute(
            "INSERT INTO incidents (system_id, system_name, kind, key, severity, detail, silent) VALUES (?,?,?,?,?,?,?)",
            (system_id, name["name"] if name else "", kind, key, rule["severity"], str(detail)[:500], 1 if silent else 0)).lastrowid
        if not silent:
            notify.queue(conn, incident_id, "open")
        return "opened", incident_id
    if not bad and current and (count["good"] >= CLEAR_AFTER or not rule["enabled"]):
        return "closed", close(conn, current["id"])
    return None


def close(conn, incident_id):
    """Beendet eine Störung und meldet das Ende – ausser sie entstand still, während einer Wartung."""
    row = conn.execute("SELECT silent FROM incidents WHERE id=? AND closed_at IS NULL", (incident_id,)).fetchone()
    if row:
        conn.execute("UPDATE incidents SET closed_at=datetime('now') WHERE id=?", (incident_id,))
        if not row["silent"]:
            notify.queue(conn, incident_id, "close")
    return incident_id


def close_kinds(conn, system_id, kinds):
    """Die Grundlage der Regeln ist weg (kein Zugang mehr, keine Prüfung mehr): offene Störungen dazu enden still."""
    marks = ",".join("?" * len(kinds))
    conn.execute("UPDATE incidents SET closed_at=datetime('now') WHERE system_id=? AND closed_at IS NULL AND kind IN ({})".format(marks),
                 [system_id] + list(kinds))
    conn.execute("DELETE FROM watch_state WHERE system_id=? AND kind IN ({})".format(marks), [system_id] + list(kinds))


def evaluate_bmc(conn, entry):
    """Nach einer Abfrage des BMC: ``entry`` ist der Stand des Systems (``bmc.state``)."""
    if not entry or entry["level"] == "pending":
        return
    system_id, level = entry["id"], entry["level"]
    observe(conn, system_id, "bmc_down", level == "down", entry["error"])
    observe(conn, system_id, "bmc_denied", level == "denied", entry["error"])
    if entry["ok"]:             # über Zustand und Strom sagt nur ein BMC etwas, der geantwortet hat
        causes = ", ".join(entry["causes"])
        observe(conn, system_id, "health_critical", level == "critical", causes)
        observe(conn, system_id, "health_warning", level == "warning", causes)
        observe(conn, system_id, "power_off", entry["power"] == "off")


def evaluate_snmp(conn, entry, detail=""):
    """Nach einer Abfrage über SNMP: ``entry`` ist der Stand des Geräts (``nas.state``), ``detail`` nennt in Worten,
    was es bemängelt."""
    if not entry or entry["level"] == "pending":
        return
    system_id, level = entry["id"], entry["level"]
    observe(conn, system_id, "snmp_down", level == "down", entry["error"])
    observe(conn, system_id, "snmp_denied", level == "denied", entry["error"])
    if entry["ok"]:             # über seinen Zustand sagt nur ein Gerät etwas, das geantwortet hat
        observe(conn, system_id, "snmp_critical", level == "critical", detail)
        observe(conn, system_id, "snmp_warning", level == "warning", detail)


def evaluate_host(conn, entry):
    """Nach einer Abfrage eines Linux-Servers über SSH: ``entry`` ist sein Stand (``hosts.state``)."""
    if not entry or entry["level"] in ("pending", "unconfirmed"):       # noch nicht fertig eingerichtet: keine Störung
        return
    system_id, level = entry["id"], entry["level"]
    observe(conn, system_id, "host_down", level == "down", entry["error"])
    observe(conn, system_id, "host_denied", level == "denied", entry["error"])
    if entry["ok"]:             # über seinen Zustand sagt nur ein Server etwas, der geantwortet hat
        detail = ", ".join(entry["reasons"])
        observe(conn, system_id, "host_critical", level == "critical", detail)
        observe(conn, system_id, "host_warning", level == "warning", detail)
        observe(conn, system_id, "host_reboot", bool(entry["data"].get("os", {}).get("reboot")))
        observe(conn, system_id, "host_security", entry["n_security"] > 0, str(entry["n_security"]) if entry["n_security"] else "")


def close_key(conn, system_id, kinds, key):
    """Die Grundlage einer Störung mit Schlüssel ist weg (die Anwendung gelöscht oder umbenannt): Sie endet still."""
    marks = ",".join("?" * len(kinds))
    conn.execute("UPDATE incidents SET closed_at=datetime('now') WHERE system_id=? AND key=? AND closed_at IS NULL AND kind IN ({})".format(marks),
                 [system_id, key] + list(kinds))
    conn.execute("DELETE FROM watch_state WHERE system_id=? AND key=? AND kind IN ({})".format(marks), [system_id, key] + list(kinds))


def evaluate_reach(conn, system_id, found):
    """Nach einer Prüfung der Erreichbarkeit: ``found`` = {"ping": True|False|None, "ports": {22: True, …}}."""
    if found.get("ping") is None:
        close_kinds(conn, system_id, ["ping_down"])
    else:
        observe(conn, system_id, "ping_down", not found["ping"])
    wanted = {str(port) for port in found.get("ports", {})}
    for row in conn.execute("SELECT id, key FROM incidents WHERE system_id=? AND kind='port_down' AND closed_at IS NULL", (system_id,)).fetchall():
        if row["key"] not in wanted:        # der Port wird nicht mehr geprüft
            conn.execute("UPDATE incidents SET closed_at=datetime('now') WHERE id=?", (row["id"],))
    for port, ok in found.get("ports", {}).items():
        observe(conn, system_id, "port_down", not ok, "TCP {}".format(port), key=str(port))


def incidents(conn, modules=None, open_only=True, limit=100):
    """Störungen, die jüngsten zuerst. ``modules``: nur Regeln dieser Module (None = alle)."""
    kinds = [k for k, spec in KINDS.items() if modules is None or spec["module"] in modules]
    if not kinds:
        return []
    marks = ",".join("?" * len(kinds))
    sql = ("SELECT i.*, s.maintenance_until > datetime('now') AS maintenance FROM incidents i LEFT JOIN systems s ON s.id=i.system_id "
           "WHERE i.kind IN ({}) AND i.closed_at IS {} NULL ORDER BY i.id DESC LIMIT ?").format(marks, "" if open_only else "NOT")
    return db.all_(conn, sql, kinds + [limit])


def count_open(conn, modules=None):
    kinds = [k for k, spec in KINDS.items() if modules is None or spec["module"] in modules]
    if not kinds:
        return 0
    return conn.execute("SELECT COUNT(*) FROM incidents WHERE closed_at IS NULL AND kind IN ({})".format(",".join("?" * len(kinds))),
                        kinds).fetchone()[0]


# --------------------------------------------------------------------------- #
# Schwellen
# --------------------------------------------------------------------------- #

def limits(conn):
    """Die Schwellen, wie sie gelten: Vorgabe, überschrieben von dem, was gespeichert ist. 0 heisst: aus."""
    found = dict(LIMITS)
    for row in conn.execute("SELECT key, value FROM settings WHERE key LIKE 'limit.%'"):
        name = row["key"][6:]
        if name in found:
            try:
                found[name] = float(row["value"]) if name == "load_warn" else int(row["value"])
            except ValueError:
                pass
    return found


def save_limits(conn, form):
    """Platte auffällig ab 50–99 %, kritisch darüber bis 100 %; Arbeitsspeicher ab 50–100 % oder leer (aus);
    Last je Prozessor ab 0,5–100 oder leer (aus)."""
    def number(name, low, high, kind=int, empty=None):
        text = str(form.get(name) or "").strip().replace(",", ".")
        if not text and empty is not None:
            return empty
        try:
            value = kind(text)
        except ValueError:
            raise notify.Invalid("watch.err_limit")
        if value == 0 and empty is not None:
            return empty
        if not low <= value <= high:
            raise notify.Invalid("watch.err_limit")
        return value

    warn = number("disk_warn", 50, 99)
    crit = number("disk_crit", warn + 1, 100)
    values = {"disk_warn": warn, "disk_crit": crit, "mem_warn": number("mem_warn", 50, 100, empty=0),
              "load_warn": number("load_warn", 0.5, 100, kind=float, empty=0)}
    for name, value in values.items():
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)", ("limit." + name, str(value)))
    return values


# --------------------------------------------------------------------------- #
# Lebenszeichen: Wer überwacht den Maschinisten?
# --------------------------------------------------------------------------- #

def heartbeat(conn):
    """{"url", "minutes", "at" (letzter Aufruf), "error" (leer: gelungen), "age" (Sekunden seit dem letzten Aufruf)}"""
    found = {"url": "", "minutes": "5", "at": "", "error": ""}
    for row in conn.execute("SELECT key, value FROM settings WHERE key LIKE 'heartbeat.%'"):
        if row["key"][10:] in found:
            found[row["key"][10:]] = row["value"]
    found["minutes"] = int(found["minutes"]) if str(found["minutes"]).isdigit() else 5
    age = conn.execute("SELECT strftime('%s','now') - strftime('%s', ?)", (found["at"],)).fetchone()[0] if found["at"] else None
    found["age"] = age
    return found


def save_heartbeat(conn, form):
    url = str(form.get("heartbeat_url") or "").strip()
    if url and not re.fullmatch(r"https?://[^\s/]+(/[^\s]*)?", url):
        raise notify.Invalid("watch.err_heartbeat_url")
    minutes = str(form.get("heartbeat_minutes") or "5").strip()
    if not minutes.isdigit() or not 1 <= int(minutes) <= 1440:
        raise notify.Invalid("watch.err_heartbeat_minutes")
    for key, value in (("url", url), ("minutes", str(int(minutes)))):
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?,?)", ("heartbeat." + key, value))
    if not url:
        conn.execute("DELETE FROM settings WHERE key IN ('heartbeat.at', 'heartbeat.error')")


def beat(force=False):
    """Ruft die Adresse des Lebenszeichens auf, wenn es fällig ist. Gibt True (gelungen), False (gescheitert) oder
    None (nichts zu tun) zurück. Gesendet wird nichts als der Aufruf selbst."""
    with db.get() as conn:
        found = heartbeat(conn)
    if not found["url"] or (not force and found["age"] is not None and found["age"] < found["minutes"] * 60 - 5):
        return None
    request = urllib.request.Request(found["url"], headers={"User-Agent": "Maschinist/{}".format(RELEASE)})
    try:
        with urllib.request.urlopen(request, timeout=HEARTBEAT_WAIT) as response:
            response.read(200)
        error = ""
    except urllib.error.HTTPError as exc:
        error = "HTTP {}".format(exc.code)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        error = str(getattr(exc, "reason", exc))[:300] or exc.__class__.__name__
    with db.get() as conn:
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('heartbeat.at', datetime('now'))")
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('heartbeat.error', ?)", (error,))
    return not error


tasks.every(60, "lebenszeichen")(lambda: tasks.spawn(beat))
