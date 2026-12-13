"""Watchdog: aus dem Stand der Systeme werden Störungen.

Eine Regel prüft einen Zustand (der BMC antwortet nicht, der Server gilt als kritisch, ein Port ist zu). Sie schlägt
erst an, wenn der Zustand mehrere Messungen in Folge anhält – eine einzelne verlorene Antwort ist keine Störung. Dann
entsteht eine Störung und, über ``notify``, eine Meldung. Ist der Zustand wieder gut, endet die Störung, ebenfalls
erst nach mehreren guten Messungen in Folge.

Während einer Wartung (``systems.maintenance_until``) entstehen Störungen weiter – sie sind zu sehen –, aber es geht
keine Meldung hinaus, auch nicht bei ihrem Ende.
"""
from . import db, notify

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
}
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
