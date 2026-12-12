"""Erreichbarkeit von aussen: Antwortet ein System auf Ping, sind seine Ports offen?

Geprüft wird die Adresse des Systems (die des Betriebssystems, nicht die des BMC), jede Minute, neben dem Zeitgeber
her. Aus dem Ergebnis macht ``watch`` Störungen.
"""
import json
import platform
import socket
import subprocess

from . import db, tasks, watch

PORTS_MAX = 8
TIMEOUT = 3


def clean_ports(text):
    """«22, 443» -> «22,443». Wirft ValueError bei etwas anderem als Portnummern."""
    ports = []
    for part in str(text or "").replace(";", ",").replace(" ", ",").split(","):
        if not part:
            continue
        if not part.isdigit() or not 1 <= int(part) <= 65535:
            raise ValueError(part)
        if int(part) not in ports:
            ports.append(int(part))
    if len(ports) > PORTS_MAX:
        raise ValueError("zu viele")
    return ",".join(str(p) for p in ports)


def ping(address):
    """Ein Ping. Die Adresse beginnt nie mit einem Strich (``systems.clean_address``)."""
    wait = ["-t", "2"] if platform.system() == "Darwin" else ["-W", "2"]
    try:
        return subprocess.run(["ping", "-c", "1"] + wait + [address], capture_output=True, timeout=TIMEOUT + 3,
                              stdin=subprocess.DEVNULL).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def tcp(address, port):
    try:
        with socket.create_connection((address, port), timeout=TIMEOUT):
            return True
    except OSError:
        return False


def check(address, want_ping, ports):
    """Prüft ein System: {"ping": True|False|None, "ports": {22: True, …}}. None heisst: wird nicht geprüft."""
    return {"ping": ping(address) if want_ping else None, "ports": {port: tcp(address, port) for port in ports}}


def targets(conn):
    return [r[0] for r in conn.execute("SELECT id FROM systems WHERE address<>'' AND (watch_ping=1 OR watch_ports<>'') ORDER BY id")]


def poll(system_id):
    with db.get() as conn:
        row = conn.execute("SELECT address, watch_ping, watch_ports FROM systems WHERE id=?", (system_id,)).fetchone()
    if not row or not row["address"]:
        return None
    ports = [int(p) for p in row["watch_ports"].split(",") if p]
    found = check(row["address"], bool(row["watch_ping"]), ports)          # ohne offene Verbindung zur Datenbank
    with db.get() as conn:
        if not conn.execute("SELECT 1 FROM systems WHERE id=?", (system_id,)).fetchone():
            return None
        conn.execute("INSERT OR REPLACE INTO reach_state (system_id, checked_at, data) VALUES (?, datetime('now'), ?)",
                     (system_id, json.dumps(found)))
        watch.evaluate_reach(conn, system_id, found)
    return found


@tasks.every(60, "erreichbarkeit")
def poll_all():
    with db.get() as conn:
        ids = targets(conn)
        # wo nichts mehr geprüft wird, gilt auch nichts mehr
        for row in conn.execute("SELECT system_id FROM reach_state WHERE system_id NOT IN (SELECT id FROM systems WHERE "
                                "address<>'' AND (watch_ping=1 OR watch_ports<>''))").fetchall():
            conn.execute("DELETE FROM reach_state WHERE system_id=?", (row["system_id"],))
            watch.close_kinds(conn, row["system_id"], ["ping_down", "port_down"])
    for system_id in ids:
        tasks.spawn(poll, system_id)
    return ids


def overview(conn):
    """Die geprüften Systeme samt letztem Ergebnis."""
    rows = db.all_(conn, "SELECT s.id, s.name, s.address, s.watch_ping, s.watch_ports, r.checked_at, r.data FROM systems s "
                         "LEFT JOIN reach_state r ON r.system_id=s.id WHERE s.address<>'' AND (s.watch_ping=1 OR s.watch_ports<>'') "
                         "ORDER BY s.name COLLATE NOCASE")
    for row in rows:
        data = json.loads(row.pop("data") or "{}")
        row["ping"], row["ports"] = data.get("ping"), data.get("ports") or {}
    return rows
