"""Modul Systeme: Stand der Server, wie ihn ihr Betriebssystem über SSH nennt.

Maschinist meldet sich mit seinem eigenen Schlüssel an und lässt auf dem Server das Programm ``maschinist-lesen``
laufen (app/static/maschinist-lesen.sh) – das einzige, das der Server ihm erlaubt. Dessen Ausgabe wird hier gelesen,
als Stand festgehalten und, was Zahlen sind, in den Verlauf gelegt.
"""
import json
import re
import threading
import time
from pathlib import Path

from . import config, db, metrics, modules, ssh, systems, tasks, vault, watch

PREFIX = "os:"
STALE = 5                       # so viele verpasste Abfragen, bis ein Stand als veraltet gilt
UPDATES_EVERY = 6 * 3600        # ausstehende Updates: alle sechs Stunden
AUTH_RETRY = 900                # Sekunden Pause, nachdem der Server den Schlüssel abgelehnt hat
AUTH_CAUSES = ("auth", "hostkey")
DISK_WARN, DISK_CRIT = 90, 97   # Prozent belegt, ab denen eine Platte auffällt

DISKS_EVERY = 300               # Platten ändern sich langsam: Ihre Belegung kommt nur alle fünf Minuten in den Verlauf

_lock = threading.Lock()
_busy = set()
_disk_slot = {}                 # Nummer des Systems -> Fünf-Minuten-Abschnitt, in dem die Platten zuletzt in den Verlauf kamen


def script_version(name="maschinist-lesen.sh"):
    """Die Fassung eines der Programme für die Server, die Maschinist mitbringt – aus dem Skript selbst gelesen."""
    text = (Path(__file__).parent / "static" / name).read_text(encoding="utf-8")
    found = re.search(r"^VERSION=(\d+)$", text, re.M)
    return int(found.group(1)) if found else 0


SCRIPT_VERSION = script_version()
PFLEGEN_VERSION = script_version("maschinist-pflegen.sh")
FULL_SINCE = 2                  # ab dieser Fassung kennt maschinist-pflegen den vollständigen Lauf
CLEAN_SINCE = 3                 # ab dieser räumt es nach jedem Lauf auf und kann Pakete sperren
RESTART_SINCE = 4               # ab dieser startet es fehlgeschlagene Dienste neu
APPS_SINCE = 5                  # ab dieser schaltet es freigegebene Dienste und liest ihr Protokoll
FILES_SINCE = 6                 # ab dieser liest und schreibt es freigegebene Dateien und löst Aktionen aus
RELEASES_SINCE = 9              # ab dieser Fassung nennt maschinist-lesen, welche Dateien und Aktionen freigegeben sind
LONG_SINCE = 7                  # ab dieser Fassung lässt maschinist-pflegen eine Aktion als eigenen Lauf laufen …
LONG_READ_SINCE = 10            # … und ab dieser reicht maschinist-lesen den Auftrag dazu durch


# --------------------------------------------------------------------------- #
# Leser
# --------------------------------------------------------------------------- #

HEAD = re.compile(r"maschinist-lesen (\d+) (\w+)")


def _sections(text, verb):
    """Ausgabe von ``maschinist-lesen`` -> {Abschnitt: [Zeilen]}. Wirft ``ssh.SshError``, wenn nicht dieses Programm
    geantwortet hat (etwa weil der Schlüssel auf dem Server nicht an es gebunden ist) oder die Ausgabe abbricht."""
    lines = [line.rstrip("\r") for line in (text or "").splitlines()]
    head = HEAD.fullmatch(lines[0].strip()) if lines else None
    if not head or head.group(2) != verb:
        raise ssh.SshError("Auf dem Server antwortet nicht das Programm «maschinist-lesen».", "script")
    found, current = {"_version": int(head.group(1))}, None
    for line in lines[1:]:
        name = re.fullmatch(r"\[(\w+)\]", line.strip())
        if name:
            current = found.setdefault(name.group(1), [])
        elif current is not None and line.strip():
            current.append(line)
    if "ende" not in found:
        raise ssh.SshError("Die Antwort des Servers ist unvollständig.", "script")
    return found


def _pairs(lines):
    found = {}
    for line in lines:
        key, sep, value = line.partition("=")
        if sep and key.strip() not in found:
            found[key.strip()] = value.strip()
    return found


def _number(text, kind=float):
    try:
        return kind(text)
    except (TypeError, ValueError):
        return None


def _percent(part, whole):
    return round(100 * part / whole, 1) if whole and part is not None else None


def parse(text):
    """Ausgabe des Auftrags «lesen» -> Stand des Servers."""
    found = _sections(text, "lesen")
    os_, load, cpu, mem = (_pairs(found.get(name, [])) for name in ("os", "load", "cpu", "mem"))
    total, available = _number(mem.get("MemTotal"), int), _number(mem.get("MemAvailable"), int)
    swap, swap_free = _number(mem.get("SwapTotal"), int), _number(mem.get("SwapFree"), int)
    disks = []
    for line in found.get("disk", []):
        parts = line.split("|", 5)
        size, used, free = (_number(p, int) for p in parts[2:5]) if len(parts) == 6 else (None, None, None)
        if None in (size, used, free) or not (parts[5].startswith("/") or parts[1] == "zpool"):
            continue                # ein ZFS-Pool steht mit seinem Namen da, alles andere mit seinem Einhängepunkt
        disks.append({"source": parts[0], "type": parts[1], "size": size, "used": used, "free": free, "mount": parts[5],
                      "percent": _percent(used, used + free) or 0.0})        # wie df: belegt von dem, was Benutzern zusteht
    busy = _number(cpu.get("busy"), int)
    return {
        "os": {"name": os_.get("name", ""), "id": os_.get("id", ""), "kernel": os_.get("kernel", ""), "arch": os_.get("arch", ""),
               "hostname": os_.get("hostname", ""), "uptime": _number(os_.get("uptime"), int), "cpus": _number(os_.get("cpus"), int) or 1,
               "reboot": os_.get("reboot") == "1", "pflegen": _number(os_.get("pflegen"), int) or 0},      # 0: nicht freigegeben; sonst die Fassung
        "load": [_number(load.get(key)) for key in ("1", "5", "15")],
        "cpu": None if busy is None else round(busy / 10, 1),
        "mem": {"total": total, "available": available, "percent": _percent(None if None in (total, available) else total - available, total),
                "swap": swap, "swap_percent": _percent(None if None in (swap, swap_free) else swap - swap_free, swap)},
        "disks": sorted(disks, key=lambda d: (d["type"] != "zpool", d["mount"])),     # die Pools zuerst
        "failed": [line.strip() for line in found.get("failed", [])][:50],
        "script": found["_version"],
    }


PACKAGE = re.compile(r"(\S+?)/(\S+)\s+(\S+)\s+(\S+)(?:\s+\[upgradable from: ([^\]]+)\])?")


def parse_updates(text):
    """Ausgabe des Auftrags «updates» -> {"manager", "lists" (Zeitpunkt der Paketlisten), "packages": [...]}.
    Ein Sicherheitsupdate erkennt man an seiner Herkunft (…-security)."""
    found = _sections(text, "updates")
    head = _pairs(found.get("updates", []))
    kept = {line.strip() for line in found.get("kept", [])}      # was apt zurückhielte, weil dafür anderes weichen müsste
    held = sorted({line.strip() for line in found.get("held", []) if line.strip()})        # vom Administrator gesperrt
    unused = sorted({line.strip() for line in found.get("unused", []) if line.strip()})    # braucht niemand mehr
    packages = []
    for line in found.get("packages", []):
        match = PACKAGE.fullmatch(line.strip())
        if match:
            packages.append({"name": match.group(1), "suite": match.group(2), "version": match.group(3), "from": match.group(5) or "",
                             "security": "security" in match.group(2).lower(), "held": match.group(1) in held,
                             # ein gesperrtes Paket nennt apt auch «zurückgehalten» – hier zählt nur, was der Server selbst zurückhält
                             "kept": match.group(1) in kept and match.group(1) not in held})
    return {"manager": head.get("manager", ""), "lists": _number(head.get("lists"), int), "packages": packages,
            "held": held, "unused": unused}


def split_disks(disks, warn=DISK_WARN):
    """Teilt die Platten für die Anzeige: (immer zu sehen, eingeklappt).

    Nennt der Server seine ZFS-Pools, stehen die Dateisysteme darin – bei Proxmox je Container eines – eingeklappt da:
    Wie voll es ist, sagt der Pool. Ein Dateisystem, das selbst fast voll ist, bleibt aber immer zu sehen."""
    pools = any(d["type"] == "zpool" for d in disks)
    more = [d for d in disks if pools and d["type"] == "zfs" and d["percent"] < warn]
    return [d for d in disks if d not in more], more


def level_of(data, limits=None):
    """Wie es dem Server geht, soweit die Lesung es zeigt: ('ok' | 'warning' | 'critical', [Gründe]).
    ``limits``: die Schwellen aus den Einstellungen (``watch.limits``); ohne sie gelten die Vorgaben."""
    limits = limits or watch.LIMITS
    full = [d for d in data.get("disks", []) if d["percent"] >= limits["disk_warn"]]
    reasons = ["{} {:.0f} %".format(d["mount"], d["percent"]) for d in full] + list(data.get("failed", []))
    memory = data.get("mem", {}).get("percent")
    if limits["mem_warn"] and memory is not None and memory >= limits["mem_warn"]:
        reasons.append("RAM {:.0f} %".format(memory))
    load, cpus = (data.get("load") or [None, None])[1:2], data.get("os", {}).get("cpus") or 1
    if limits["load_warn"] and load and load[0] is not None and load[0] / cpus >= limits["load_warn"]:
        reasons.append("Load {:.1f} ({} CPU)".format(load[0], cpus))
    if any(d["percent"] >= limits["disk_crit"] for d in full):
        return "critical", reasons
    return ("warning", reasons) if reasons else ("ok", [])


# --------------------------------------------------------------------------- #
# Abfrage
# --------------------------------------------------------------------------- #

def targets(conn):
    """Alle Systeme mit Zugang über SSH."""
    return [r[0] for r in conn.execute("SELECT system_id FROM accesses WHERE kind='ssh' ORDER BY system_id")]


def _failed(conn, system_id, text, cause=""):
    """Hält fest, dass die Abfrage gescheitert ist – und woran. Die letzte gelungene Lesung bleibt stehen."""
    conn.execute("INSERT INTO host_state (system_id, ok, error, cause) VALUES (?, 0, ?, ?) ON CONFLICT(system_id) DO UPDATE SET "
                 "checked_at=datetime('now'), ok=0, error=excluded.error, cause=excluded.cause", (system_id, str(text)[:500], cause))
    watch.evaluate_host(conn, state(conn, system_id))
    return False


def values_of(data, disks=True):
    """Was aus einer Lesung in den Verlauf kommt: {Name: Zahl} – mit oder ohne die Belegung der Platten."""
    values = {PREFIX + "load": data["load"][0], PREFIX + "cpu": data["cpu"], PREFIX + "mem": data["mem"]["percent"],
              PREFIX + "swap": data["mem"]["swap_percent"]}
    if disks:
        values.update({PREFIX + "disk:" + d["mount"]: d["percent"] for d in data["disks"]})
    return values


def poll(system_id, force=False):
    """Fragt einen Server ab und hält den Stand fest. Gibt zurück, ob er geantwortet hat (None: kein Zugang, es läuft
    schon eine Abfrage, oder Maschinist wartet nach einer Ablehnung)."""
    with _lock:
        if system_id in _busy:
            return None
        _busy.add(system_id)
    try:
        with db.get() as conn:
            access = systems.accesses(conn, system_id).get("ssh")
            if not access:
                return None
            access["options"] = access["opts"]
            last = conn.execute("SELECT cause, checked_at, updates_at, strftime('%s','now') - strftime('%s', checked_at) AS age, "
                                "strftime('%s','now') - strftime('%s', updates_at) AS updates_age FROM host_state WHERE system_id=?",
                                (system_id,)).fetchone()
            if not access["options"].get("host_key"):
                return _failed(conn, system_id, "Der Schlüssel des Servers ist noch nicht bestätigt.", "unconfirmed")
            # Lehnt der Server den Schlüssel ab, wartet Maschinist, bevor es von selbst wieder anklopft: Wiederholte
            # Fehlversuche lassen manche Server die Adresse von Maschinist sperren.
            if (not force and last and last["cause"] in AUTH_CAUSES and last["age"] < AUTH_RETRY
                    and access["changed_at"] < last["checked_at"]):
                return None
            try:
                private = ssh.keypair(conn)[0]
            except vault.VaultError as exc:
                return _failed(conn, system_id, str(exc))
        want_updates = force or not last or last["updates_at"] is None or last["updates_age"] >= UPDATES_EVERY
        try:
            data = parse(ssh.run(access, private, "lesen"))
        except ssh.SshError as exc:
            with db.get() as conn:
                return _failed(conn, system_id, str(exc), exc.cause)
        updates = None
        if want_updates:
            try:
                updates = parse_updates(ssh.run(access, private, "updates", timeout=120))
            except ssh.SshError:
                updates = None              # die Lesung selbst ist gelungen; die Updates kommen beim nächsten Mal
        with db.get() as conn:
            if not conn.execute("SELECT 1 FROM systems WHERE id=?", (system_id,)).fetchone():
                return None                 # inzwischen gelöscht
            conn.execute("INSERT INTO host_state (system_id, ok, error, cause, data, read_at) VALUES (?, 1, '', '', ?, datetime('now')) "
                         "ON CONFLICT(system_id) DO UPDATE SET checked_at=datetime('now'), ok=1, error='', cause='', data=excluded.data, "
                         "read_at=excluded.read_at", (system_id, json.dumps(data)))
            slot = int(time.time()) // DISKS_EVERY
            metrics.store(conn, system_id, values_of(data, disks=force or _disk_slot.get(system_id) != slot))
            _disk_slot[system_id] = slot
            if updates is not None:
                conn.execute("UPDATE host_state SET updates=?, updates_at=datetime('now') WHERE system_id=?", (json.dumps(updates), system_id))
            watch.evaluate_host(conn, state(conn, system_id))
        if not force:                       # nur bei der Abfrage nach der Uhr – nicht, wenn jemand «Jetzt abfragen» drückt
            from . import heal              # hier, weil heal seinerseits dieses Modul braucht
            heal.services(system_id)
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


if config.SSH_SECONDS > 0:
    tasks.every(config.SSH_SECONDS, "ssh")(poll_all)


def forget(conn, system_id):
    """Der Zugang ist weg: Der Stand gilt nicht mehr. Die Messwerte bleiben als Verlauf."""
    conn.execute("DELETE FROM host_state WHERE system_id=?", (system_id,))
    watch.close_kinds(conn, system_id, list(watch.HOST_KINDS))


# --------------------------------------------------------------------------- #
# Für die Seiten
# --------------------------------------------------------------------------- #

SELECT = ("SELECT s.id, s.name, s.address, s.group_id, s.auto_restart, g.name AS group_name, a.address AS ssh_address, a.port AS ssh_port, "
          "a.username AS ssh_user, a.options AS access_options, h.checked_at, h.ok, h.error, h.cause, h.data, h.read_at, h.updates, "
          "h.updates_at, strftime('%s','now') - strftime('%s', h.checked_at) AS age "
          "FROM systems s JOIN accesses a ON a.system_id=s.id AND a.kind='ssh' "
          "LEFT JOIN system_groups g ON g.id=s.group_id LEFT JOIN host_state h ON h.system_id=s.id ")


def _shape(row, limits=None):
    data = json.loads(row.pop("data") or "{}")
    updates = json.loads(row.pop("updates") or "{}")
    row["confirmed"] = bool(json.loads(row.pop("access_options") or "{}").get("host_key"))
    row["data"], row["read"] = data, bool(data)
    row["packages"] = updates.get("packages", [])
    row["manager"], row["lists"] = updates.get("manager", ""), updates.get("lists")
    row["held"], row["unused"] = updates.get("held", []), updates.get("unused", [])
    row["n_updates"] = len(row["packages"])
    row["n_held"] = sum(1 for p in row["packages"] if p.get("held"))         # gesperrt: Diese spielt kein Lauf ein
    row["n_open"] = row["n_updates"] - row["n_held"]
    row["n_security"] = sum(1 for p in row["packages"] if p["security"] and not p.get("held"))
    row["n_kept"] = sum(1 for p in row["packages"] if p.get("kept"))
    row["n_unused"] = len(row["unused"])
    row["paused"] = (row.get("cause") or "") in AUTH_CAUSES
    # auf dem Server liegt eine ältere Fassung des Programms, als Maschinist mitbringt (Lesungen von früher kennen keine)
    row["script_old"] = bool(data) and data.get("script", 1) < SCRIPT_VERSION
    # der Server hat das Einspielen freigegeben (sagt die letzte Lesung) und nennt einen Paketverwalter, den Maschinist kennt
    pflegen = int(data.get("os", {}).get("pflegen") or 0) if data else 0
    row["can_update"], row["can_full"], row["can_clean"] = pflegen >= 1, pflegen >= FULL_SINCE, pflegen >= CLEAN_SINCE
    row["can_restart"], row["can_apps"] = pflegen >= RESTART_SINCE, pflegen >= APPS_SINCE
    row["can_files"] = pflegen >= FILES_SINCE and bool(data) and data.get("script", 1) >= RELEASES_SINCE
    row["can_long"] = pflegen >= LONG_SINCE and bool(data) and data.get("script", 1) >= LONG_READ_SINCE
    row["pflegen_old"] = 1 <= pflegen < PFLEGEN_VERSION
    row["stale"] = bool(row["checked_at"]) and row["age"] is not None and row["age"] > max(config.SSH_SECONDS, 60) * STALE
    row["reasons"] = []
    if not row["confirmed"]:
        row["level"] = "unconfirmed"
    elif row["checked_at"] is None:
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
            "down": sum(1 for e in entries if e["level"] in ("down", "denied", "unconfirmed")),
            "updates": sum(e["n_updates"] for e in entries), "reboot": sum(1 for e in entries if e["read"] and e["data"]["os"]["reboot"])}


def _summary(conn, user, t):
    from . import nas           # hier, weil nas seinerseits dieses Modul nicht braucht, die Übersicht aber beide zählt
    found, devices = counts(conn), nas.counts(conn)
    found["total"] += devices["total"]
    found["trouble"] += devices["trouble"]
    found["down"] += devices["down"]
    figures = [(t("host.sum_systems"), found["total"])]
    for key in ("trouble", "down", "updates", "reboot"):
        if found[key]:
            figures.append((t("host.sum_" + key), found[key]))
    if devices["upgrade"]:
        figures.append((t("nas.sum_upgrade"), devices["upgrade"]))
    return figures


modules.SUMMARIES["systeme"] = _summary
