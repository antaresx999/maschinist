"""Systeme, ihre Gruppen und ihre Zugänge.

Ein System ist ein Server oder Gerät. Was Maschinist damit tun kann, hängt an seinen Zugängen: je Art höchstens
einer. Das Passwort eines Zugangs liegt verschlüsselt in der Datenbank (``vault``) und verlässt dieses Modul nur
über ``secret_of`` – in keine Seite, in kein Protokoll.
"""
import ipaddress
import re
from datetime import datetime, timezone

import json

from . import db, vault


class Invalid(ValueError):
    def __init__(self, key, **kw):
        super().__init__(key)
        self.key, self.kw = key, kw


# Arten von Zugängen. Weitere (SSH, SNMP, Wake-on-LAN) kommen mit ihren Etappen dazu.
# port: Vorgabe; user/secret: erlaubte Zeichen. IPMI 2.0 kennt Namen bis 16 und Passwörter bis 20 Zeichen.
# options: weitere Angaben der Art mit ihren erlaubten Werten (privilege: die Rolle des Benutzers am BMC).
KINDS = {
    "bmc": {"port": 623, "user": re.compile(r"[\x21-\x7e]{1,16}"), "secret": re.compile(r"[\x20-\x7e]{1,20}"),
            "options": {"privilege": ("USER", "OPERATOR", "ADMINISTRATOR"), "protocol": ("ipmi", "redfish")},
            "ports": {"ipmi": 623, "redfish": 443}},
    # SSH: kein Passwort – Maschinist meldet sich mit seinem eigenen Schlüssel an. ``keep``: Angaben, die Maschinist
    # selbst zum Zugang merkt und die bleiben, solange Adresse und Port dieselben sind (der bestätigte Schlüssel des Servers).
    "ssh": {"port": 22, "user": re.compile(r"[a-z_][a-z0-9_\-]{0,31}"), "secret": None, "keep": ("host_key",)},
    # SNMP Version 3 (lesen): Benutzer mit Passwort; ``secret2``: ein zweites Passwort für die Verschlüsselung (leer:
    # dasselbe wie das erste); ``text``: freie Angaben mit ihrer Form (mac: Hardware-Adresse fürs Wecken über das Netz).
    "snmp": {"port": 161, "user": re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]{0,31}"), "secret": re.compile(r"[\x20-\x7e]{8,64}"),
             "secret2": re.compile(r"[\x20-\x7e]{8,64}"), "options": {"auth": ("SHA", "MD5"), "priv": ("AES", "DES", "none")},
             "text": {"mac": re.compile(r"[0-9A-Fa-f]{2}([:-]?[0-9A-Fa-f]{2}){5}")}},
}

NAME_MAX, NOTE_MAX, TAGS_MAX, TAG_MAX = 60, 2000, 12, 30
_HOST = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?")


def clean_address(text, required=False):
    """Name oder Adresse eines Rechners im Netz. Beginnt nie mit einem Strich – so kann sie kein Programm, dem sie
    später übergeben wird, als Schalter lesen."""
    text = (text or "").strip()
    if not text:
        if required:
            raise Invalid("sys.err_address_missing")
        return ""
    try:
        return str(ipaddress.ip_address(text.strip("[]")))
    except ValueError:
        pass
    if not _HOST.fullmatch(text):
        raise Invalid("sys.err_address")
    return text.lower()


def clean_tags(text):
    """«web, Test ,web» -> «web, Test»"""
    seen, tags = set(), []
    for part in re.split(r"[,;\n]", text or ""):
        tag = " ".join(part.split())[:TAG_MAX]
        if tag and tag.lower() not in seen:
            seen.add(tag.lower())
            tags.append(tag)
    return ", ".join(tags[:TAGS_MAX])


def _name(text, key):
    name = " ".join((text or "").split())
    if not name or len(name) > NAME_MAX:
        raise Invalid(key, n=NAME_MAX)
    return name


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------- #
# Gruppen
# --------------------------------------------------------------------------- #

def groups(conn):
    return db.all_(conn, "SELECT g.*, (SELECT COUNT(*) FROM systems s WHERE s.group_id=g.id) AS n_systems "
                         "FROM system_groups g ORDER BY g.sort, g.name COLLATE NOCASE")


def group(conn, group_id):
    return db.one(conn, "SELECT * FROM system_groups WHERE id=?", (group_id,))


def add_group(conn, name):
    name = _name(name, "sys.err_group_name")
    if conn.execute("SELECT 1 FROM system_groups WHERE name=?", (name,)).fetchone():
        raise Invalid("sys.err_group_exists", name=name)
    position = conn.execute("SELECT COALESCE(MAX(sort), 0) + 1 FROM system_groups").fetchone()[0]
    return conn.execute("INSERT INTO system_groups (name, sort) VALUES (?,?)", (name, position)).lastrowid


def rename_group(conn, group_id, name):
    name = _name(name, "sys.err_group_name")
    if conn.execute("SELECT 1 FROM system_groups WHERE name=? AND id<>?", (name, group_id)).fetchone():
        raise Invalid("sys.err_group_exists", name=name)
    conn.execute("UPDATE system_groups SET name=? WHERE id=?", (name, group_id))
    return name


def delete_group(conn, group_id):
    """Löscht die Gruppe. Ihre Systeme bleiben und stehen danach ohne Gruppe da."""
    conn.execute("DELETE FROM system_groups WHERE id=?", (group_id,))


# --------------------------------------------------------------------------- #
# Systeme
# --------------------------------------------------------------------------- #

def system(conn, system_id):
    return db.one(conn, "SELECT s.*, g.name AS group_name FROM systems s LEFT JOIN system_groups g ON g.id=s.group_id "
                        "WHERE s.id=?", (system_id,))


def grouped(conn):
    """Alle Systeme nach Gruppe: [{"group": {...} oder None, "systems": [...]}]; ohne Gruppe steht zuletzt."""
    rows = db.all_(conn, "SELECT s.*, (SELECT GROUP_CONCAT(a.kind) FROM accesses a WHERE a.system_id=s.id) AS kinds "
                         "FROM systems s ORDER BY s.name COLLATE NOCASE")
    for row in rows:
        row["kinds"] = sorted((row["kinds"] or "").split(",")) if row["kinds"] else []
    blocks = [{"group": g, "systems": [r for r in rows if r["group_id"] == g["id"]]} for g in groups(conn)]
    loose = [r for r in rows if r["group_id"] is None]
    if loose or not blocks:
        blocks.append({"group": None, "systems": loose})
    return blocks


def save_system(conn, system_id, form):
    """Legt ein System an (``system_id`` None) oder ändert es. Gibt die Nummer zurück."""
    name = _name(form.get("name"), "sys.err_name")
    if conn.execute("SELECT 1 FROM systems WHERE name=? AND id IS NOT ?", (name, system_id)).fetchone():
        raise Invalid("sys.err_exists", name=name)
    group_id = _int(form.get("group_id"))
    if group_id and not group(conn, group_id):
        group_id = None
    values = (name, clean_address(form.get("address")), group_id or None, clean_tags(form.get("tags")),
              str(form.get("note") or "").strip()[:NOTE_MAX])
    watching = None
    if form.get("watch_form") == "1":       # die Angaben zur Überwachung stehen nur im Formular des Systems
        try:                                 # geprüft wird alles, bevor etwas geschrieben ist
            ports = reach_ports(form.get("watch_ports"))
        except ValueError:
            raise Invalid("sys.err_ports")
        watching = (1 if form.get("watch_ping") == "1" else 0, ports, utc_from_local(form.get("maintenance_until")),
                    1 if form.get("auto_restart") == "1" else 0)
    if system_id is None:
        system_id = conn.execute("INSERT INTO systems (name, address, group_id, tags, note) VALUES (?,?,?,?,?)", values).lastrowid
    else:
        conn.execute("UPDATE systems SET name=?, address=?, group_id=?, tags=?, note=? WHERE id=?", values + (system_id,))
    if watching:
        conn.execute("UPDATE systems SET watch_ping=?, watch_ports=?, maintenance_until=?, auto_restart=? WHERE id=?", watching + (system_id,))
    return system_id


def reach_ports(text):
    from .reach import clean_ports          # hier, weil reach seinerseits watch und damit die Datenbank braucht
    return clean_ports(text)


def utc_from_local(text):
    """«2026-12-24T18:00» (Ortszeit, aus dem Formular) -> «2026-12-24 17:00:00» (UTC, für die Datenbank); leer -> None."""
    text = str(text or "").strip()
    if not text:
        return None
    try:
        local = datetime.strptime(text[:16], "%Y-%m-%dT%H:%M")
    except ValueError:
        raise Invalid("sys.err_maintenance")
    return local.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def local_from_utc(value):
    """Umgekehrt, für das Formular; abgelaufene Zeiten erscheinen leer."""
    if not value:
        return ""
    moment = datetime.strptime(str(value)[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return "" if moment <= datetime.now(timezone.utc) else moment.astimezone().strftime("%Y-%m-%dT%H:%M")


def delete_system(conn, system_id):
    """Löscht das System samt seinen Zugängen aus Maschinist. Am Server selbst ändert das nichts."""
    conn.execute("DELETE FROM systems WHERE id=?", (system_id,))


# --------------------------------------------------------------------------- #
# Zugänge
# --------------------------------------------------------------------------- #

def _purpose(system_id, kind):
    return "access:{}:{}".format(system_id, kind)


def accesses(conn, system_id):
    """Die Zugänge eines Systems als {Art: Angaben} – ohne das Passwort, nur mit ``has_secret``."""
    found = {}
    for row in db.all_(conn, "SELECT * FROM accesses WHERE system_id=?", (system_id,)):
        row["has_secret"] = bool(row.pop("secret"))
        row["opts"] = json.loads(row["options"] or "{}")
        found[row["kind"]] = row
    return found


def save_access(conn, system_id, kind, form):
    """Legt den Zugang dieser Art an oder ändert ihn. Ein leeres Passwort lässt das gespeicherte, wie es ist."""
    spec = KINDS.get(kind)
    if not spec:
        raise Invalid("sys.err_kind")
    address = clean_address(form.get("address"), required=True)
    port = _int(form.get("port")) if str(form.get("port") or "").strip() else spec["port"]
    if port is None or not 1 <= port <= 65535:
        raise Invalid("sys.err_port")
    # Der Weg zum BMC bringt seinen Port mit. Steht noch der übliche Port des anderen Wegs da, gilt der eigene.
    ports, way = spec.get("ports", {}), str(form.get("protocol") or "")
    if way in ports and port in ports.values():
        port = ports[way]
    username = str(form.get("username") or "").strip()
    if not spec["user"].fullmatch(username):
        raise Invalid("sys.err_user_" + kind)
    secret = str(form.get("secret") or "")
    current = conn.execute("SELECT secret, address, port, options FROM accesses WHERE system_id=? AND kind=?", (system_id, kind)).fetchone()
    if spec["secret"] is None:
        sealed = ""
    elif secret:
        if not spec["secret"].fullmatch(secret):
            raise Invalid("sys.err_secret_" + kind)
        sealed = vault.encrypt(secret, _purpose(system_id, kind))
    elif current and current["secret"]:
        sealed = current["secret"]
    else:
        raise Invalid("sys.err_secret_missing")
    chosen = {key: str(form.get(key)) for key, allowed in spec.get("options", {}).items() if form.get(key) in allowed}
    before = json.loads(current["options"] or "{}") if current else {}
    for key, pattern in spec.get("text", {}).items():
        value = str(form.get(key) or "").strip()
        if value and not pattern.fullmatch(value):
            raise Invalid("sys.err_" + key)
        if value:
            chosen[key] = value
    if spec.get("secret2"):                     # ein zweites Passwort, verschlüsselt wie das erste; leer lässt es, wie es ist
        second = str(form.get("secret2") or "")
        if second:
            if not spec["secret2"].fullmatch(second):
                raise Invalid("sys.err_secret_" + kind)
            chosen["secret2"] = vault.encrypt(second, _purpose(system_id, kind + "-2"))
        elif before.get("secret2"):
            chosen["secret2"] = before["secret2"]
    if current and (current["address"], current["port"]) == (address, port):
        chosen.update({key: before[key] for key in spec.get("keep", ()) if key in before})
    options = json.dumps(chosen)
    if current:
        conn.execute("UPDATE accesses SET address=?, port=?, username=?, secret=?, options=?, changed_at=datetime('now') "
                     "WHERE system_id=? AND kind=?", (address, port, username, sealed, options, system_id, kind))
    else:
        conn.execute("INSERT INTO accesses (system_id, kind, address, port, username, secret, options) VALUES (?,?,?,?,?,?,?)",
                     (system_id, kind, address, port, username, sealed, options))


def set_option(conn, system_id, kind, **values):
    """Trägt beim Zugang Angaben nach, die Maschinist selbst merkt (None entfernt eine). Gibt zurück, ob es den Zugang gibt."""
    row = conn.execute("SELECT options FROM accesses WHERE system_id=? AND kind=?", (system_id, kind)).fetchone()
    if not row:
        return False
    options = json.loads(row["options"] or "{}")
    for key, value in values.items():
        if value is None:
            options.pop(key, None)
        else:
            options[key] = value
    conn.execute("UPDATE accesses SET options=?, changed_at=datetime('now') WHERE system_id=? AND kind=?", (json.dumps(options), system_id, kind))
    return True


def delete_access(conn, system_id, kind):
    return conn.execute("DELETE FROM accesses WHERE system_id=? AND kind=?", (system_id, kind)).rowcount


def secret_of(conn, system_id, kind):
    """Das Passwort eines Zugangs im Klartext – nur für die Verbindung zum Gerät, nie für eine Seite."""
    row = conn.execute("SELECT secret FROM accesses WHERE system_id=? AND kind=?", (system_id, kind)).fetchone()
    return vault.decrypt(row["secret"], _purpose(system_id, kind)) if row else ""


def secret2_of(conn, system_id, kind):
    """Das zweite Passwort eines Zugangs im Klartext – oder '' (dann gilt das erste)."""
    row = conn.execute("SELECT options FROM accesses WHERE system_id=? AND kind=?", (system_id, kind)).fetchone()
    sealed = json.loads(row["options"] or "{}").get("secret2") if row else ""
    return vault.decrypt(sealed, _purpose(system_id, kind + "-2")) if sealed else ""


def count_with(conn, kind):
    return conn.execute("SELECT COUNT(*) FROM accesses WHERE kind=?", (kind,)).fetchone()[0]


def counts(conn):
    return {"systems": conn.execute("SELECT COUNT(*) FROM systems").fetchone()[0],
            "groups": conn.execute("SELECT COUNT(*) FROM system_groups").fetchone()[0]}
