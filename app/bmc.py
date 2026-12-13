"""Stand der BMC: abfragen, festhalten, für die Seiten aufbereiten.

Der Zeitgeber fragt jeden BMC regelmässig ab (``config.IPMI_SECONDS``). Eine Abfrage läuft neben dem Zeitgeber her,
je System höchstens eine zugleich: Ein Gerät, das langsam oder gar nicht antwortet, hält die anderen nicht auf.
Während der Abfrage ist keine Verbindung zur Datenbank offen.
"""
import json
import logging
import threading
import time

from . import config, console, db, ipmi, metrics, modules, redfish, systems, tasks, vault, watch

log = logging.getLogger("maschinist.bmc")

EVENTS_EVERY = 600          # Ereignisprotokoll des Geräts: alle zehn Minuten
INVENTORY_EVERY = 6 * 3600  # Typ, Seriennummern, Firmware: alle sechs Stunden
AUTH_CAUSES = ("password", "user", "privilege")      # der BMC hat die Anmeldung abgelehnt
AUTH_RETRY = 900            # so lange wartet Maschinist danach, bevor es von selbst wieder versucht
SILENT_AFTER = 6            # scheitert die Sitzung erst nach so vielen Sekunden, hat unter der Adresse niemand geantwortet
STALE = 5                   # nach so vielen Abfrage-Perioden ohne neuen Stand gilt er als veraltet
PREFIX = "ipmi:"            # Vorspann der Messwerte dieses Moduls
WATTS = PREFIX + "Stromaufnahme"
GROUPS = ("temperature", "fan", "voltage", "current", "power", "other")      # Arten von Sensoren mit Messwert

_busy, _lock = set(), threading.Lock()


def targets(conn):
    """Alle Systeme mit Zugang zum BMC."""
    return [r[0] for r in conn.execute("SELECT system_id FROM accesses WHERE kind='bmc' ORDER BY system_id")]


def _age(conn, column, system_id):
    row = conn.execute("SELECT strftime('%s','now') - strftime('%s', {}) FROM bmc_state WHERE system_id=?".format(column),
                       (system_id,)).fetchone()
    return row[0] if row and row[0] is not None else None


def _failed(conn, system_id, text, cause=""):
    """Hält fest, dass die Abfrage gescheitert ist – und woran, soweit bekannt. Der letzte gelesene Stand bleibt stehen."""
    conn.execute("INSERT INTO bmc_state (system_id, ok, error, cause) VALUES (?, 0, ?, ?) ON CONFLICT(system_id) DO UPDATE SET "
                 "checked_at=datetime('now'), ok=0, error=excluded.error, cause=excluded.cause", (system_id, text[:500], cause))
    watch.evaluate_bmc(conn, state(conn, system_id))
    return False


def _read_ipmi(access, secret, want_events, want_inventory):
    """Eine Runde über IPMI – in derselben Form, die ``redfish.read`` zurückgibt."""
    started = time.monotonic()
    try:
        chassis = ipmi.chassis(access, secret)
        sensors = ipmi.with_states(ipmi.sensors(access, secret), ipmi.states(access, secret))
        watts, watts_note = ipmi.power_watts(access, secret)
        events = ipmi.events(access, secret) if want_events else None
        inventory = ipmi.inventory(access, secret) if want_inventory else None
    except ipmi.IpmiError as exc:
        # keine Sitzung, und ipmitool nennt keinen Grund: Hat es lange gedauert, hat dort niemand geantwortet
        if not exc.cause and ipmi.NO_SESSION in str(exc) and time.monotonic() - started > SILENT_AFTER:
            exc.cause = "silent"
        raise
    level, causes = ipmi.health(sensors, chassis)
    # über IPMI geht jede Art zu schalten; Startgerät und Lampe lassen sich setzen, aber nicht einheitlich lesen
    return {"can": {"power": list(ipmi.POWER), "rearm": False}, "boot": None, "led": None,
            "power": chassis.get("System Power", "").lower(), "chassis": chassis, "sensors": sensors, "watts": watts,
            "watts_note": watts_note, "level": level, "causes": causes, "events": events, "inventory": inventory, "pin": ""}


def poll(system_id, force=False):
    """Fragt den BMC eines Systems ab und hält den Stand fest. Gibt zurück, ob er geantwortet hat (None: kein Zugang
    oder es läuft schon eine Abfrage)."""
    with _lock:
        if system_id in _busy:
            return None
        _busy.add(system_id)
    try:
        with db.get() as conn:
            access = systems.accesses(conn, system_id).get("bmc")
            if not access:
                return None
            access["options"] = json.loads(access.get("options") or "{}")
            events_age, inventory_age = _age(conn, "events_at", system_id), _age(conn, "inventory_at", system_id)
            # Hat der BMC die Anmeldung abgelehnt, wartet Maschinist, bevor es von selbst wieder anklopft: Ein BMC sperrt
            # ein Konto nach wenigen Fehlversuchen. Sofort geht es weiter, sobald der Zugang geändert ist – oder auf Knopfdruck.
            last = conn.execute("SELECT cause, checked_at, data, inventory, strftime('%s','now') - strftime('%s', checked_at) AS age "
                                "FROM bmc_state WHERE system_id=?", (system_id,)).fetchone()
            before = json.loads(last["data"] or "{}").get("protocol", "") if last else ""
            if (not force and last and last["cause"] in AUTH_CAUSES and last["age"] < AUTH_RETRY
                    and access["changed_at"] < last["checked_at"]):
                return None
            try:
                secret = systems.secret_of(conn, system_id, "bmc")
            except vault.VaultError as exc:       # etwa nach einer Wiederherstellung ohne den passenden Schlüssel
                return _failed(conn, system_id, str(exc))
        protocol = access["options"].get("protocol") or "ipmi"
        switched = bool(before) and before != protocol          # anderer Weg als zuletzt: Ereignisse und Hardware neu lesen
        want_events = force or switched or events_age is None or events_age >= EVENTS_EVERY
        # nach einem Update von Maschinist fehlen dem gemerkten Stand die Einstellungen des BMC: gleich nachlesen
        known = "settings" in json.loads(last["inventory"] or "{}") if last else False
        want_inventory = force or switched or not known or inventory_age is None or inventory_age >= INVENTORY_EVERY
        try:
            found = (redfish.read if protocol == "redfish" else _read_ipmi)(access, secret, want_events, want_inventory)
        except ipmi.IpmiError as exc:
            with db.get() as conn:
                return _failed(conn, system_id, str(exc), exc.cause)
        sensors, watts, events, inventory = found["sensors"], found["watts"], found["events"], found["inventory"]
        level, power = found["level"], found["power"]
        data = json.dumps({"sensors": sensors, "chassis": found["chassis"], "causes": found["causes"],
                           "watts_note": found["watts_note"], "protocol": protocol, "can": found["can"],
                           "boot": found["boot"], "led": found["led"]})
        with db.get() as conn:
            if not conn.execute("SELECT 1 FROM systems WHERE id=?", (system_id,)).fetchone():
                return None                       # inzwischen gelöscht
            conn.execute(
                "INSERT INTO bmc_state (system_id, ok, error, power, health, watts, data, read_at) "
                "VALUES (?, 1, '', ?, ?, ?, ?, datetime('now')) ON CONFLICT(system_id) DO UPDATE SET "
                "checked_at=datetime('now'), ok=1, error='', cause='', power=excluded.power, health=excluded.health, "
                "watts=excluded.watts, data=excluded.data, read_at=excluded.read_at",
                (system_id, power if power in ("on", "off") else "", level, watts, data))
            values = {PREFIX + s["name"]: s["value"] for s in sensors if s["kind"] in GROUPS}
            values[WATTS] = watts
            metrics.store(conn, system_id, values)
            if switched:                          # die Einträge des anderen Wegs tragen andere Nummern und Texte
                conn.execute("DELETE FROM bmc_events WHERE system_id=?", (system_id,))
            if found["pin"] and not access["options"].get("tls_pin"):
                # beim ersten Mal das Zertifikat merken; wer den Zugang neu speichert, lässt es neu merken
                conn.execute("UPDATE accesses SET options=? WHERE system_id=? AND kind='bmc'",
                             (json.dumps(dict(access["options"], tls_pin=found["pin"])), system_id))
            if events is not None:
                conn.executemany(
                    "INSERT OR IGNORE INTO bmc_events (system_id, record, at, sensor, event, direction) VALUES (?,?,?,?,?,?)",
                    [(system_id, e["record"], e["at"], e["sensor"], e["event"], e["direction"]) for e in events])
                conn.execute("UPDATE bmc_state SET events_at=datetime('now') WHERE system_id=?", (system_id,))
            if inventory is not None:
                conn.execute("UPDATE bmc_state SET inventory=?, inventory_at=datetime('now') WHERE system_id=?",
                             (json.dumps(inventory), system_id))
            watch.evaluate_bmc(conn, state(conn, system_id))
        return True
    finally:
        with _lock:
            _busy.discard(system_id)


class NotPossible(RuntimeError):
    """Diesen Eingriff bietet der BMC (oder dieser Weg zu ihm) nicht an."""


def act(system_id, kind, **params):
    """Ein Eingriff am BMC: 'power' (action), 'boot' (device, uefi), 'identify' (on) oder 'rearm'.

    Gibt zurück, was der BMC dazu sagt. Wirft ``ipmi.IpmiError``, wenn er den Eingriff nicht annimmt, und
    ``NotPossible``, wenn es ihn auf diesem Weg nicht gibt. Wer das darf und ob es bestätigt ist, prüft die Seite;
    hier geht der Befehl hinaus.
    """
    with db.get() as conn:
        access = systems.accesses(conn, system_id).get("bmc")
        if not access:
            raise NotPossible("kein Zugang")
        access["options"] = json.loads(access.get("options") or "{}")
        secret = systems.secret_of(conn, system_id, "bmc")
    tool = redfish if (access["options"].get("protocol") or "ipmi") == "redfish" else ipmi
    if kind == "power":
        return tool.power(access, secret, params["action"])
    if kind == "boot":
        return tool.bootdev(access, secret, params["device"], params.get("uefi", True))
    if kind == "identify":
        return tool.identify(access, secret, params["on"])
    if kind == "rearm" and tool is redfish:
        return redfish.rearm(access, secret)
    if kind == "fan":
        return tool.set_fan_mode(access, secret, params["mode"])
    if kind == "policy" and tool is ipmi:           # über Redfish bieten die geprüften Geräte das nicht an
        return ipmi.set_policy(access, secret, params["policy"])
    if kind == "sel_clear":
        said = tool.clear_events(access, secret)
        with db.get() as conn:                      # was Maschinist davon gemerkt hatte, gilt nicht mehr
            conn.execute("DELETE FROM bmc_events WHERE system_id=?", (system_id,))
        return said
    raise NotPossible(kind)


REDFISH_PORT = 443


def graphical_link(system_id):
    """Adresse, unter der der BMC seine grafische Konsole im Browser öffnet – mit einem Schlüssel für diese eine
    Sitzung. Das geht nur über Redfish: Ist beim Zugang IPMI gewählt, fragt Maschinist mit demselben Benutzer am
    üblichen Port von HTTPS. Wirft ``NotPossible`` (kein Zugang) oder ``redfish.RedfishError``."""
    with db.get() as conn:
        access = systems.accesses(conn, system_id).get("bmc")
        if not access:
            raise NotPossible("kein Zugang")
        access["options"] = json.loads(access.get("options") or "{}")
        secret = systems.secret_of(conn, system_id, "bmc")
    if (access["options"].get("protocol") or "ipmi") != "redfish":
        access = dict(access, port=REDFISH_PORT)
    url, pin = redfish.console_link(access, secret)
    if pin and not access["options"].get("tls_pin"):      # wie beim Lesen: beim ersten Mal das Zertifikat merken
        with db.get() as conn:
            conn.execute("UPDATE accesses SET options=? WHERE system_id=? AND kind='bmc'",
                         (json.dumps(dict(access["options"], tls_pin=pin)), system_id))
    return url


def poll_all():
    with db.get() as conn:
        ids = targets(conn)
    for system_id in ids:
        tasks.spawn(poll, system_id)
    return ids


if config.IPMI_SECONDS > 0:
    tasks.every(config.IPMI_SECONDS, "ipmi")(poll_all)


def forget(conn, system_id):
    """Der Zugang ist weg: Der Stand gilt nicht mehr. Messwerte und Ereignisse bleiben als Verlauf."""
    conn.execute("DELETE FROM bmc_state WHERE system_id=?", (system_id,))
    watch.close_kinds(conn, system_id, watch.BMC_KINDS)
    console.forget(system_id)


# --------------------------------------------------------------------------- #
# Für die Seiten
# --------------------------------------------------------------------------- #

def _shape(row):
    """Eine Zeile aus bmc_state samt System -> Angaben für die Seiten."""
    data = json.loads(row.pop("data") or "{}")
    row["sensors"] = data.get("sensors", [])
    row["chassis"] = data.get("chassis", {})
    row["causes"] = data.get("causes", [])
    row["watts_note"] = data.get("watts_note", "")
    row["can"] = data.get("can") or {"power": [], "rearm": False}
    row["boot"], row["led"] = data.get("boot"), data.get("led")
    policy = row["chassis"].get("Power Restore Policy", "")          # nennt nur IPMI, bei jeder Abfrage
    row["policy"] = policy if policy in ipmi.POLICIES else ""
    row["protocol"] = json.loads(row.pop("access_options", None) or "{}").get("protocol") or "ipmi"
    # die Weboberfläche des BMC: am üblichen Port von HTTPS – ausser Redfish läuft an einem eigenen
    host = "[{}]".format(row["bmc_address"]) if ":" in (row["bmc_address"] or "") else row["bmc_address"]
    own_port = row["protocol"] == "redfish" and row.get("bmc_port") not in (None, 443)
    row["web_url"] = "https://{}{}/".format(host, ":{}".format(row["bmc_port"]) if own_port else "")
    row["inventory"] = json.loads(row.get("inventory") or "{}")
    row["settings"] = row["inventory"].get("settings") or {}
    row["paused"] = (row.get("cause") or "") in AUTH_CAUSES
    limit = max(config.IPMI_SECONDS, 60) * STALE
    row["stale"] = bool(row["checked_at"]) and row["age"] is not None and row["age"] > limit
    # Gesamtzustand für Anzeige und Zählung: keine Antwort wiegt schwerer als jeder Sensor
    if row["checked_at"] is None:
        row["level"] = "pending"
    elif not row["ok"]:      # geantwortet und abgelehnt ist etwas anderes als gar keine Antwort
        row["level"] = "denied" if row["paused"] else "down"
    else:
        row["level"] = row["health"] or "ok"
    return row


SELECT = ("SELECT s.id, s.name, s.address, s.group_id, g.name AS group_name, a.address AS bmc_address, a.port AS bmc_port, a.options AS access_options, "
          "b.checked_at, b.ok, b.error, b.cause, b.power, b.health, b.watts, b.data, b.read_at, b.inventory, b.inventory_at, b.events_at, "
          "strftime('%s','now') - strftime('%s', b.checked_at) AS age "
          "FROM systems s JOIN accesses a ON a.system_id=s.id AND a.kind='bmc' "
          "LEFT JOIN system_groups g ON g.id=s.group_id LEFT JOIN bmc_state b ON b.system_id=s.id ")


def overview(conn):
    """Alle Systeme mit BMC samt Stand, nach Gruppe und Name."""
    rows = db.all_(conn, SELECT + "ORDER BY g.sort IS NULL, g.sort, g.name COLLATE NOCASE, s.name COLLATE NOCASE")
    return [_shape(r) for r in rows]


def state(conn, system_id):
    row = db.one(conn, SELECT + "WHERE s.id=?", (system_id,))
    return _shape(row) if row else None


def highlights(entry):
    """Die paar Werte für die Kachel: wärmste Temperatur, langsamster Lüfter."""
    temps = [s for s in entry["sensors"] if s["kind"] == "temperature" and s["value"] is not None]
    fans = [s for s in entry["sensors"] if s["kind"] == "fan" and s["value"] is not None]
    return {"hottest": max(temps, key=lambda s: s["value"]) if temps else None,
            "slowest": min(fans, key=lambda s: s["value"]) if fans else None, "fans": len(fans)}


def grouped_sensors(entry):
    """Sensoren mit Messwert nach Art, dazu die mit Zuständen und die ohne Wert."""
    analog = {kind: [s for s in entry["sensors"] if s["kind"] == kind and s["value"] is not None] for kind in GROUPS}
    return {"analog": {k: v for k, v in analog.items() if v},
            "supplies": [s for s in entry["sensors"] if s["kind"] == "supply"],
            "discrete": [s for s in entry["sensors"] if s["kind"] == "discrete" and s["status"] != "na"],
            "absent": [s for s in entry["sensors"] if s["status"] == "na" and s["kind"] != "supply"]}


def events(conn, system_id, limit=50):
    """Ereignisse des Geräts, die jüngsten zuerst (solche ohne Zeit zuletzt)."""
    return db.all_(conn, "SELECT * FROM bmc_events WHERE system_id=? ORDER BY at='' , at DESC, id DESC LIMIT ?", (system_id, limit))


def counts(conn):
    entries = overview(conn)
    return {"total": len(entries), "trouble": sum(1 for e in entries if e["level"] in ("warning", "critical")),
            "down": sum(1 for e in entries if e["level"] in ("down", "denied"))}


def _summary(conn, user, t):
    found = counts(conn)
    figures = [(t("ipmi.sum_systems"), found["total"])]
    if found["trouble"]:
        figures.append((t("ipmi.sum_trouble"), found["trouble"]))
    if found["down"]:
        figures.append((t("ipmi.sum_down"), found["down"]))
    return figures


modules.SUMMARIES["ipmi"] = _summary
