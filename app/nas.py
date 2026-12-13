"""Geräte über SNMP lesen – zuerst die Synology DiskStation.

Eine Synology hat keinen BMC. Über SNMP nennt sie ihren Zustand (System, Netzteil, Lüfter, Temperatur), ihre Platten,
ihre Speicherpools und ob eine neue Fassung von DSM bereitsteht; dazu kommen die Angaben, die jedes Gerät mit einem
gewöhnlichen SNMP-Dienst kennt (Last, Prozessor, Arbeitsspeicher, Dateisysteme, Netzwerkkarten). Ein Gerät, das die
Nummern von Synology nicht kennt, wird mit diesen allgemeinen Angaben gelesen.

Maschinist urteilt nicht selbst über Platten und Pools: Es übernimmt das Urteil, das das Gerät über sich fällt.
Die Nummern stammen aus der «Synology DiskStation MIB Guide».
"""
import json
import re
import threading
import time

from . import config, db, i18n, metrics, modules, snmp, systems, tasks, vault, watch, wol

PREFIX = "nas:"
STALE = 5
AUTH_RETRY = 900                # Sekunden Pause, nachdem das Gerät die Anmeldung abgelehnt hat
AUTH_CAUSES = ("auth", "user", "level")
INVENTORY_EVERY = 3600          # Netzwerkkarten: einmal in der Stunde
SLOW_EVERY = 300                # Belegung und Temperatur der Platten: alle fünf Minuten in den Verlauf
VOLUME_WARN, VOLUME_CRIT = 90, 97

SYSTEM = "1.3.6.1.2.1.1"                    # Name, Beschreibung
UPTIME = "1.3.6.1.2.1.25.1.1"               # Laufzeit des Geräts (die in SYSTEM ist nur die des SNMP-Dienstes)
SYNO = "1.3.6.1.4.1.6574"                   # alles von Synology
LOAD = "1.3.6.1.4.1.2021.10.1.3"            # Last über 1, 5 und 15 Minuten
MEMORY = "1.3.6.1.4.1.2021.4"
CPU = "1.3.6.1.4.1.2021.11"
STORAGE = "1.3.6.1.2.1.25.2.3.1"            # Dateisysteme
IF_NAME, IF_MAC, IF_UP = "1.3.6.1.2.1.2.2.1.2", "1.3.6.1.2.1.2.2.1.6", "1.3.6.1.2.1.2.2.1.8"
FIXED_DISK = "1.3.6.1.2.1.25.2.1.4"

# Zustände, wie Synology sie zählt
DISK_BAD = (4, 5)               # Systempartition fehlerhaft, abgestürzt
HEALTH_WARN, HEALTH_BAD = (2,), (3, 4)      # Warnung; kritisch, fällt aus
RAID_BAD = (11, 12)             # beeinträchtigt (eine Platte fehlt), abgestürzt
RAID_WARN = (2,)                # wird repariert
RAID_NAMED = (1, 2, 7, 8, 11, 12, 13)       # Zustände mit eigenem Text; alle anderen heissen «in Arbeit»
VOLUME = re.compile(r"/volume\d+")          # ein Volume selbst – nicht die Ordner, die Synology darunter noch einmal einblendet
RAID_VOLUME = re.compile(r"volume \d+", re.I)       # in der Tabelle der Speicherpools führt Synology auch die Volumes

_lock = threading.Lock()
_busy = set()
_slow_slot = {}


def _table(rows, base):
    """Zeilen unterhalb von ``base`` als {Spalte: {Zeile: Wert}} – die Nummer endet auf Spalte und Zeile."""
    found, prefix = {}, base + "."
    for oid, value in rows:
        if oid.startswith(prefix):
            column, _, index = oid[len(prefix):].partition(".")
            found.setdefault(column, {})[index] = value
    return found


def _scalars(rows):
    return dict(rows)


def _int(value):
    return value if isinstance(value, int) else None


def _kib(value):
    return int(value) // 1024 if isinstance(value, int) else None


def _float(value):
    try:
        return float(str(value).replace(",", "."))
    except (TypeError, ValueError):
        return None


def shape(system, syno, load, memory, cpu, storage, uptime=()):
    """Die Antworten des Geräts -> der Stand, wie Maschinist ihn sich merkt."""
    sysv, s = _scalars(system), _scalars(syno)
    ticks = _scalars(uptime).get(UPTIME + ".0")
    if not isinstance(ticks, int):
        ticks = sysv.get(SYSTEM + ".3.0")
    data = {
        "vendor": "synology" if s else "",
        "system": {"name": str(sysv.get(SYSTEM + ".5.0") or ""), "descr": str(sysv.get(SYSTEM + ".1.0") or "")[:200],
                   "uptime": ticks // 100 if isinstance(ticks, int) else None,
                   "model": str(s.get(SYNO + ".1.5.1.0") or ""), "serial": str(s.get(SYNO + ".1.5.2.0") or ""),
                   "version": str(s.get(SYNO + ".1.5.3.0") or ""), "upgrade": _int(s.get(SYNO + ".1.5.4.0"))},
        "status": {"system": _int(s.get(SYNO + ".1.1.0")), "temperature": _int(s.get(SYNO + ".1.2.0")),
                   "power": _int(s.get(SYNO + ".1.3.0")), "fan": _int(s.get(SYNO + ".1.4.1.0")),
                   "cpu_fan": _int(s.get(SYNO + ".1.4.2.0"))},
        "disks": [], "pools": [], "volumes": [],
    }
    disks = _table(syno, SYNO + ".2.1.1")
    for index in sorted(disks.get("2", {}), key=lambda i: int(i) if i.isdigit() else 0):
        get = lambda column: disks.get(column, {}).get(index)      # noqa: E731
        data["disks"].append({"name": str(get("2") or ""), "model": " ".join(str(get("3") or "").split()), "type": str(get("4") or ""),
                              "status": _int(get("5")), "temperature": _int(get("6")), "bad_sectors": _int(get("9")),
                              "remain_life": _int(get("11")), "health": _int(get("13"))})
    pools = _table(syno, SYNO + ".3.1.1")
    for index in sorted(pools.get("2", {}), key=lambda i: int(i) if i.isdigit() else 0):
        get = lambda column: pools.get(column, {}).get(index)      # noqa: E731
        total, free = _kib(get("5")), _kib(get("4"))
        name = str(get("2") or "")
        data["pools"].append({"name": name, "kind": "volume" if RAID_VOLUME.fullmatch(name) else "pool", "status": _int(get("3")),
                              "total": total, "free": free,
                              "percent": round(100 * (total - free) / total, 1) if total and free is not None else None})
    files = _table(storage, STORAGE)
    names = files.get("3", {})
    wanted = [i for i, name in names.items() if VOLUME.fullmatch(str(name))]                # Synology: nur die Volumes selbst
    if not wanted:
        wanted = [i for i, name in names.items() if str(name).startswith("/") and not str(name).startswith(("/dev", "/proc", "/sys", "/run"))
                  and str(files.get("2", {}).get(i, "")).lstrip(".") == FIXED_DISK]
    for index in sorted(wanted, key=lambda i: str(names[i])):
        unit, size, used = _int(files.get("4", {}).get(index)), _int(files.get("5", {}).get(index)), _int(files.get("6", {}).get(index))
        if unit and size:
            data["volumes"].append({"mount": str(names[index]), "size": size * unit // 1024, "used": (used or 0) * unit // 1024,
                                    "percent": round(100 * (used or 0) / size, 1)})
    loads = [_float(value) for _, value in sorted(load)]
    data["load"] = dict(zip(("1", "5", "15"), loads)) if len(loads) >= 3 and None not in loads[:3] else {}
    idle = _int(_scalars(cpu).get(CPU + ".11.0"))
    data["cpu"] = 100 - idle if idle is not None and 0 <= idle <= 100 else None
    m = _scalars(memory)
    total, free = _int(m.get(MEMORY + ".5.0")), _int(m.get(MEMORY + ".6.0"))
    if total:
        available = (free or 0) + (_int(m.get(MEMORY + ".14.0")) or 0) + (_int(m.get(MEMORY + ".15.0")) or 0)
        data["mem"] = {"total": total, "available": min(available, total), "percent": round(100 * (total - min(available, total)) / total, 1),
                       "swap_total": _int(m.get(MEMORY + ".3.0")) or 0, "swap_free": _int(m.get(MEMORY + ".4.0")) or 0}
    else:
        data["mem"] = {}
    return data


def interfaces(names, macs, ups):
    """Netzwerkkarten mit Hardware-Adresse: [{"name", "mac", "up"}] – ohne die, die nur im Gerät selbst bestehen."""
    found, seen = [], set()
    for oid, name in sorted(names, key=lambda row: (str(row[1]).startswith("ovs"), str(row[1]))):       # die Karte selbst vor ihrer Brücke
        index = oid.rsplit(".", 1)[1]
        mac = wol.clean_mac(str(dict(macs).get("{}.{}".format(IF_MAC, index)) or ""))
        # ohne das, was nur im Gerät selbst besteht – und jede Hardware-Adresse einmal: Eine Synology mit Open vSwitch
        # nennt jede Karte ein zweites Mal als «ovs_…»
        if mac and mac not in seen and not str(name).startswith(("lo", "docker", "veth", "sit", "tun", "tap", "virbr", "ovs-system")):
            seen.add(mac)
            found.append({"name": str(name), "mac": mac, "up": dict(ups).get("{}.{}".format(IF_UP, index)) == 1})
    return found


def read(access, secret, secret2="", inventory=False):
    """Eine Runde: (Stand, Netzwerkkarten oder None). Die erste Abfrage muss gelingen; fehlt danach ein Teil, bleibt
    er leer. Wirft ``snmp.SnmpError``."""
    system = snmp.walk(access, secret, SYSTEM, secret2)

    def more(oid, hexa=False):
        try:
            return snmp.walk(access, secret, oid, secret2, hexa=hexa)
        except snmp.SnmpError:
            return []
    data = shape(system, more(SYNO), more(LOAD), more(MEMORY), more(CPU), more(STORAGE), more(UPTIME))
    cards = interfaces(more(IF_NAME), more(IF_MAC, hexa=True), more(IF_UP)) if inventory else None
    return data, cards


def reasons_of(data, limits=None):
    """Was das Gerät an sich bemängelt: [(Schwere, Schlüssel, Angaben)] – die Texte dazu stehen unter ``nas.reason_…``.
    ``limits``: die Schwellen für die Belegung (``watch.limits``); ohne sie gelten die Vorgaben."""
    warn, crit = (limits or watch.LIMITS)["disk_warn"], (limits or watch.LIMITS)["disk_crit"]
    found, status = [], data.get("status", {})
    if status.get("system") == 2:
        found.append(("critical", "system", {}))
    if status.get("power") == 2:
        found.append(("critical", "power", {}))
    if status.get("fan") == 2:
        found.append(("warning", "fan", {}))
    if status.get("cpu_fan") == 2:
        found.append(("warning", "cpu_fan", {}))
    for pool in data.get("pools", []):
        if pool["status"] in RAID_BAD:
            found.append(("critical", "pool", {"name": pool["name"], "state": pool["status"]}))
        elif pool["status"] in RAID_WARN:
            found.append(("warning", "pool", {"name": pool["name"], "state": pool["status"]}))
    for disk in data.get("disks", []):
        if disk["status"] in DISK_BAD:
            found.append(("critical", "disk", {"name": disk["name"], "state": disk["status"]}))
        elif disk["health"] in HEALTH_BAD:
            found.append(("critical", "health", {"name": disk["name"], "state": disk["health"]}))
        elif disk["health"] in HEALTH_WARN:
            found.append(("warning", "health", {"name": disk["name"], "state": disk["health"]}))
    for volume in data.get("volumes", []):
        if volume["percent"] >= warn:
            found.append(("critical" if volume["percent"] >= crit else "warning", "volume",
                          {"name": volume["mount"], "percent": round(volume["percent"])}))
    return found


def level_of(data, limits=None):
    found = reasons_of(data, limits)
    return ("critical" if any(r[0] == "critical" for r in found) else "warning" if found else "ok"), found


def raid_key(state):
    return "nas.raid_{}".format(state) if state in RAID_NAMED else "nas.raid_other"


def reason_text(reason, t):
    """Ein Mangel in Worten; ``t`` übersetzt."""
    _, key, kw = reason
    if key == "pool":
        return t("nas.reason_pool", name=kw["name"], state=t(raid_key(kw["state"]), n=kw["state"]))
    if key == "disk":
        return t("nas.reason_disk", name=kw["name"], state=t("nas.disk_{}".format(kw["state"])))
    if key == "health":
        return t("nas.reason_disk", name=kw["name"], state=t("nas.health_{}".format(kw["state"])))
    if key == "volume":
        return t("nas.reason_volume", name=kw["name"], percent=kw["percent"])
    return t("nas.reason_" + key)


def values_of(data, slow=True):
    """Messwerte für den Verlauf. ``slow``: auch, was sich langsam ändert (Belegung, Temperatur der Platten)."""
    found = {PREFIX + "temp": data.get("status", {}).get("temperature"), PREFIX + "load": data.get("load", {}).get("1"),
             PREFIX + "cpu": data.get("cpu"), PREFIX + "mem": data.get("mem", {}).get("percent")}
    if slow:
        found.update({PREFIX + "vol:" + v["mount"]: v["percent"] for v in data.get("volumes", [])})
        found.update({PREFIX + "disk:" + d["name"]: d["temperature"] for d in data.get("disks", []) if d["name"]})
    return {name: value for name, value in found.items() if value is not None}


# --------------------------------------------------------------------------- #
# Abfragen
# --------------------------------------------------------------------------- #

def targets(conn):
    return [r[0] for r in conn.execute("SELECT system_id FROM accesses WHERE kind='snmp' ORDER BY system_id")]


def _failed(conn, system_id, text, cause=""):
    conn.execute("INSERT INTO snmp_state (system_id, ok, error, cause) VALUES (?, 0, ?, ?) ON CONFLICT(system_id) DO UPDATE SET "
                 "checked_at=datetime('now'), ok=0, error=excluded.error, cause=excluded.cause", (system_id, text[:500], cause))
    _evaluate(conn, system_id)
    return False


def _evaluate(conn, system_id):
    entry = state(conn, system_id)
    t = lambda key, **kw: i18n.translate(config.DEFAULT_LANG, key, **kw)       # noqa: E731
    watch.evaluate_snmp(conn, entry, "; ".join(reason_text(r, t) for r in entry["reasons"]) if entry else "")


def poll(system_id, force=False):
    """Fragt ein Gerät ab und hält den Stand fest. Gibt zurück, ob es geantwortet hat (None: kein Zugang, es läuft
    schon eine Abfrage, oder Maschinist wartet nach einer Ablehnung)."""
    with _lock:
        if system_id in _busy:
            return None
        _busy.add(system_id)
    try:
        with db.get() as conn:
            access = systems.accesses(conn, system_id).get("snmp")
            if not access:
                return None
            access["options"] = access["opts"]
            last = conn.execute("SELECT cause, checked_at, inventory_at, strftime('%s','now') - strftime('%s', checked_at) AS age, "
                                "strftime('%s','now') - strftime('%s', inventory_at) AS inventory_age FROM snmp_state WHERE system_id=?",
                                (system_id,)).fetchone()
            # Nach einer abgelehnten Anmeldung wartet Maschinist, bevor es von selbst wieder anklopft.
            if (not force and last and last["cause"] in AUTH_CAUSES and last["age"] < AUTH_RETRY
                    and access["changed_at"] < last["checked_at"]):
                return None
            try:
                secret = systems.secret_of(conn, system_id, "snmp")
                secret2 = systems.secret2_of(conn, system_id, "snmp")
            except vault.VaultError as exc:
                return _failed(conn, system_id, str(exc))
        want_inventory = force or not last or last["inventory_at"] is None or last["inventory_age"] >= INVENTORY_EVERY
        try:
            data, cards = read(access, secret, secret2, inventory=want_inventory)
        except snmp.SnmpError as exc:
            with db.get() as conn:
                return _failed(conn, system_id, str(exc), exc.cause)
        with db.get() as conn:
            if not conn.execute("SELECT 1 FROM systems WHERE id=?", (system_id,)).fetchone():
                return None                 # inzwischen gelöscht
            conn.execute("INSERT INTO snmp_state (system_id, ok, error, cause, data, read_at) VALUES (?, 1, '', '', ?, datetime('now')) "
                         "ON CONFLICT(system_id) DO UPDATE SET checked_at=datetime('now'), ok=1, error='', cause='', data=excluded.data, "
                         "read_at=excluded.read_at", (system_id, json.dumps(data)))
            if cards is not None:
                conn.execute("UPDATE snmp_state SET inventory=?, inventory_at=datetime('now') WHERE system_id=?",
                             (json.dumps({"interfaces": cards}), system_id))
            slot = int(time.time()) // SLOW_EVERY
            # beim ersten Mal immer alles: Die Nummer eines gelöschten Systems kann wieder vergeben sein
            metrics.store(conn, system_id, values_of(data, slow=force or not last or _slow_slot.get(system_id) != slot))
            _slow_slot[system_id] = slot
            _evaluate(conn, system_id)
        return True
    finally:
        with _lock:
            _busy.discard(system_id)


def poll_all():
    with db.get() as conn:
        ids = targets(conn)
    for system_id in ids:
        tasks.spawn(poll, system_id)
    return ids


if config.SNMP_SECONDS > 0:
    tasks.every(config.SNMP_SECONDS, "snmp")(poll_all)


def forget(conn, system_id):
    """Der Zugang ist weg: Der Stand gilt nicht mehr, offene Störungen dazu enden. Die Messwerte bleiben als Verlauf."""
    conn.execute("DELETE FROM snmp_state WHERE system_id=?", (system_id,))
    watch.close_kinds(conn, system_id, ["snmp_down", "snmp_denied", "snmp_critical", "snmp_warning"])


# --------------------------------------------------------------------------- #
# Wecken über das Netz
# --------------------------------------------------------------------------- #

def macs_of(entry):
    """Die Hardware-Adressen, an die das Wecken geht: die beim Zugang eingetragene – sonst die der Netzwerkkarten,
    die das Gerät selbst genannt hat (höchstens vier)."""
    given = wol.clean_mac(entry.get("mac") or "")
    if given:
        return [given]
    cards = [c["mac"] for c in entry.get("interfaces", []) if c["name"].startswith(("eth", "ovs_eth", "en", "bond"))]
    return (cards or [c["mac"] for c in entry.get("interfaces", [])])[:4]


def wake(entry):
    """Schickt das magische Paket an jede bekannte Hardware-Adresse. Gibt die Adressen zurück; wirft ``OSError``."""
    found = macs_of(entry)
    if not found:
        raise OSError("keine Hardware-Adresse bekannt")
    where = wol.targets(entry["snmp_address"])
    for mac in found:
        wol.send(mac, where)
    return found


# --------------------------------------------------------------------------- #
# Für die Seiten
# --------------------------------------------------------------------------- #

SELECT = ("SELECT s.id, s.name, s.address, s.group_id, g.name AS group_name, a.address AS snmp_address, a.port AS snmp_port, "
          "a.username AS snmp_user, a.options AS access_options, n.checked_at, n.ok, n.error, n.cause, n.data, n.read_at, n.inventory, "
          "n.inventory_at, strftime('%s','now') - strftime('%s', n.checked_at) AS age "
          "FROM systems s JOIN accesses a ON a.system_id=s.id AND a.kind='snmp' "
          "LEFT JOIN system_groups g ON g.id=s.group_id LEFT JOIN snmp_state n ON n.system_id=s.id ")


def _shape(row, limits=None):
    data = json.loads(row.pop("data") or "{}")
    options = json.loads(row.pop("access_options") or "{}")
    row["data"], row["read"] = data, bool(data)
    row["interfaces"] = json.loads(row.pop("inventory") or "{}").get("interfaces", [])
    row["mac"] = options.get("mac", "")
    row["paused"] = (row.get("cause") or "") in AUTH_CAUSES
    row["stale"] = bool(row["checked_at"]) and row["age"] is not None and row["age"] > max(config.SNMP_SECONDS, 60) * STALE
    row["upgrade"] = bool(data) and data.get("system", {}).get("upgrade") == 1
    row["reasons"] = []
    if row["checked_at"] is None:
        row["level"] = "pending"
    elif not row["ok"]:
        row["level"] = "denied" if row["paused"] else "down"
    else:
        row["level"], row["reasons"] = level_of(data, limits)
    return row


def overview(conn):
    rows, limits = db.all_(conn, SELECT + "ORDER BY g.sort IS NULL, g.sort, g.name COLLATE NOCASE, s.name COLLATE NOCASE"), watch.limits(conn)
    return [_shape(r, limits) for r in rows]


def state(conn, system_id):
    row = db.one(conn, SELECT + "WHERE s.id=?", (system_id,))
    return _shape(row, watch.limits(conn)) if row else None


def counts(conn):
    entries = overview(conn)
    return {"total": len(entries), "trouble": sum(1 for e in entries if e["level"] in ("warning", "critical")),
            "down": sum(1 for e in entries if e["level"] in ("down", "denied")), "upgrade": sum(1 for e in entries if e["upgrade"])}
