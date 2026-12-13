"""Etappe E9, Teil 1: Geräte über SNMP lesen (zuerst die Synology), Störungen daraus, Wecken über das Netz.
Gegen ein nachgestelltes snmpbulkwalk (tests/fake_snmp.py); ein Test läuft, wo es sie gibt, mit den echten Programmen
von net-snmp gegen einen Dienst, der nur auf diesem Rechner lauscht. Kein Test fragt ein echtes Gerät."""
import os
import shutil
import socket
import subprocess
import time

import pytest

from app import config, db, nas, snmp, systems, watch, wol

from .fake_snmp import AUTH, PRIV, USER, values
from .test_systeme import add_system

ADDRESS = "192.0.2.40"


def page(sid):
    return "/admin/systeme/{}".format(sid)


def add_snmp(admin, sid, address=ADDRESS, username=USER, secret=AUTH, secret2=PRIV, **more):
    return admin.post(page(sid), data=dict(more, csrf=admin.csrf, action="access_save", kind="snmp", address=address, username=username,
                                           secret=secret, secret2=secret2), follow_redirects=True)


def device(admin, name="Speicher", **more):
    sid = add_system(admin, name, ADDRESS)
    assert "Der Zugang ist gespeichert" in add_snmp(admin, sid, **more).text
    return sid


def state(sid):
    with db.get() as conn:
        return nas.state(conn, sid)


def incidents(sid):
    with db.get() as conn:
        return [(r["kind"], r["detail"], r["closed_at"] is None) for r in
                db.all_(conn, "SELECT kind, detail, closed_at FROM incidents WHERE system_id=? ORDER BY id", (sid,))]


@pytest.fixture
def calls(tmp_path, monkeypatch):
    log = tmp_path / "snmp-aufrufe.txt"
    log.write_text("")
    monkeypatch.setenv("FAKE_SNMP_LOG", str(log))
    return log


# --------------------------------------------------------------------------- #
# Anbindung
# --------------------------------------------------------------------------- #

def test_ausgabe_lesen():
    found = snmp.parse('.1.3.6.1.2.1.1.1.0 = STRING: "Linux muster 5.10\nzweite \\"Zeile\\""\n.1.3.6.1.2.1.1.3.0 = 199\n'
                       '.1.3.6.1.4.1.6574.1.1.0 = INTEGER: 1\n.1.3.6.1.2.1.2.2.1.6.1 = ""\n.1.3.6.1.2.1.2.2.1.6.4 = Hex-STRING: 02 00 5E 00 53 01 \n'
                       '.1.3.6.1.4.1.6574.3.1.1.5.0 = Counter64: 43980465111040\n.1.3.6.1.2.1.25.2.3.1.2.1 = OID: .1.3.6.1.2.1.25.2.1.4\n'
                       '.1.3.6.1.4.1.6574.99 = No Such Object available on this agent at this OID\n'
                       '.1.3.6.1.4.1.6574.98 = No more variables left in this MIB View (It is past the end of the MIB tree)\nRauschen ohne Nummer\n')
    assert found == [("1.3.6.1.2.1.1.1.0", 'Linux muster 5.10\nzweite "Zeile"'), ("1.3.6.1.2.1.1.3.0", 199), ("1.3.6.1.4.1.6574.1.1.0", 1),
                     ("1.3.6.1.2.1.2.2.1.6.1", ""), ("1.3.6.1.2.1.2.2.1.6.4", "02005e005301"), ("1.3.6.1.4.1.6574.3.1.1.5.0", 43980465111040),
                     ("1.3.6.1.2.1.25.2.3.1.2.1", ".1.3.6.1.2.1.25.2.1.4")]
    assert snmp.parse("") == [] and snmp.parse("snmpbulkwalk: Timeout\n") == []
    # woran es scheitert, in den Worten des Programms
    assert [snmp.cause_of(t) for t in ("snmpbulkwalk: Authentication failure (incorrect password, community or key)", "snmpbulkwalk: Unknown user name",
                                       "Timeout: No Response from udp:192.0.2.40:161", "snmpbulkwalk: Timeout", "etwas anderes")] \
        == ["auth", "user", "privacy", "silent", ""]
    assert snmp.reason("No log handling enabled - using stderr logging\nCreated directory: /x\nsnmpbulkwalk: Timeout\n") == "snmpbulkwalk: Timeout"


def test_aufruf_ohne_geheimnisse(calls):
    access = {"address": ADDRESS, "port": 161, "username": USER, "options": {}}
    line = snmp.command_line(access, nas.SYNO)
    assert line[1:] == ["-r", "1", "-t", "5", "-On", "-Oe", "-Ot", "udp:192.0.2.40:161", "1.3.6.1.4.1.6574"]
    assert snmp.command_line(dict(access, address="2001:db8::7", port=1161), nas.SYNO, hexa=True)[-3:] == ["-Ox", "udp6:[2001:db8::7]:1161", nas.SYNO]
    # Benutzer und Passwörter stehen in der Datei, nie auf der Befehlszeile – auch mit Anführungszeichen und Rückstrich
    text = snmp.settings_file(access, 'a "b" \\c', "zweites#Passwort")
    assert 'defAuthPassphrase "a \\"b\\" \\\\c"' in text and 'defPrivPassphrase "zweites#Passwort"' in text and "defSecurityLevel authPriv" in text
    assert "defPrivPassphrase" not in snmp.settings_file(dict(access, options={"priv": "none"}), "passwort1") and \
        "authNoPriv" in snmp.settings_file(dict(access, options={"priv": "none"}), "passwort1")
    assert 'defPrivPassphrase "passwort1"' in snmp.settings_file(access, "passwort1")            # ohne zweites gilt das erste
    rows = snmp.walk(access, AUTH, nas.SYNO + ".1", PRIV)
    assert rows[0] == ("1.3.6.1.4.1.6574.1.1.0", 1) and ("1.3.6.1.4.1.6574.1.5.1.0", "DS-Muster+") in rows
    said = calls.read_text()
    assert AUTH not in said and PRIV not in said and USER not in said and said.count("\n") == 1
    assert not list((config.RUN_DIR).glob("snmp-*"))                   # die Datei mit den Zugangsdaten ist wieder weg
    for bad in ("1.3", "1.3.6.1; id", "-h", ""):
        with pytest.raises(snmp.SnmpError):
            snmp.walk(access, AUTH, bad, PRIV)
    with pytest.raises(snmp.SnmpError):
        snmp.walk(dict(access, username="-v"), AUTH, nas.SYNO, PRIV)
    assert said == calls.read_text()                                    # nichts davon ging an das Programm


def test_echte_programme(tmp_path, monkeypatch):
    """Die echten Programme von net-snmp gegen einen echten Dienst auf diesem Rechner, der erfundene Werte nennt."""
    daemon, walker = shutil.which("snmpd") or ("/usr/sbin/snmpd" if os.path.exists("/usr/sbin/snmpd") else None), shutil.which("snmpbulkwalk")
    if not daemon or not walker:
        pytest.skip("net-snmp ist hier nicht installiert")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    kinds = {"INTEGER": "integer", "STRING": "octet_str", "Gauge32": "gauge"}
    lines = ['createUser {} SHA "{}" AES "{}"'.format(USER, AUTH, PRIV.replace('"', '\\"')), "rouser {} priv".format(USER), "sysName muster-nas"]
    for oid, kind, value in values({"FAKE_SNMP_DEGRADED": "1"}):
        if oid.startswith(nas.SYNO) and kind in kinds and value != "":
            lines.append("override .{} {} {}".format(oid, kinds[kind], '"{}"'.format(value) if kind == "STRING" else value))
    conf = tmp_path / "snmpd.conf"
    conf.write_text("\n".join(lines) + "\n")
    process = subprocess.Popen([daemon, "-f", "-Lf", str(tmp_path / "log"), "-C", "-c", str(conf), "-p", str(tmp_path / "pid"),
                                "udp:127.0.0.1:{}".format(port)], env={"PATH": os.environ["PATH"], "SNMP_PERSISTENT_DIR": str(tmp_path / "var")},
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        monkeypatch.setattr(config, "SNMPWALK_BIN", walker)
        access, rows = {"address": "127.0.0.1", "port": port, "username": USER, "options": {}}, None
        for _ in range(20):
            try:
                rows = snmp.walk(access, AUTH, nas.SYNO + ".1", PRIV)
                break
            except snmp.SnmpError:
                if process.poll() is not None:
                    pytest.skip("der SNMP-Dienst lässt sich hier nicht starten")
                time.sleep(0.5)
        if not rows:
            pytest.skip("der SNMP-Dienst nennt die erfundenen Werte nicht")
        data, cards = nas.read(access, AUTH, PRIV, inventory=True)
        assert data["vendor"] == "synology" and data["system"]["name"] == "muster-nas" and data["system"]["model"] == "DS-Muster+"
        assert data["status"] == {"system": 1, "temperature": 41, "power": 1, "fan": 1, "cpu_fan": 1}
        assert [(d["name"], d["status"], d["temperature"], d["health"]) for d in data["disks"]] == [
            ("Drive 1", 1, 36, 1), ("Drive 2", 1, 37, 1), ("Drive 3", 1, 38, 1), ("Drive 4", 5, 39, 1), ("M.2 Drive 1", 1, 44, 1)]
        assert data["disks"][0]["model"] == "MUSTER-HDD16T" and (data["disks"][4]["bad_sectors"], data["disks"][4]["remain_life"]) == (-1, 75)
        assert [(p["name"], p["kind"], p["status"]) for p in data["pools"]] == [("Volume 1", "volume", 1), ("Storage Pool 1", "pool", 11)]
        assert isinstance(data["system"]["uptime"], int) and isinstance(cards, list)
        assert [r[1] for r in nas.reasons_of(data)][:2] == ["pool", "disk"]
        # ein falsches Passwort und ein unbekannter Benutzer – in den Worten des echten Programms
        for secret, user, cause in (("Falsches-Passwort 9", USER, "auth"), (AUTH, "fremd", "user")):
            with pytest.raises(snmp.SnmpError) as info:
                snmp.walk(dict(access, username=user), secret, nas.SYSTEM, PRIV)
            assert info.value.cause == cause, str(info.value)
    finally:
        process.terminate()
        process.wait(timeout=10)


# --------------------------------------------------------------------------- #
# Zugang
# --------------------------------------------------------------------------- #

def test_zugang_speichern(admin, clean):
    sid = add_system(admin, "Speicher", ADDRESS)
    html = admin.get(page(sid)).text
    assert "SNMP (Synology und andere Geräte)" in html and "1. Am Gerät einschalten" in html and "Terminal &amp; SNMP" in html
    for text, fields in (("Der SNMP-Benutzer besteht aus", {"username": "ma schinist"}), ("8 bis 64 Zeichen", {"secret": "kurz"}),
                         ("8 bis 64 Zeichen", {"secret2": "kurz"}), ("Eine Hardware-Adresse sieht so aus", {"mac": "00:11:32"}),
                         ("8 bis 64 Zeichen", {"secret": "Passwört-Lesen 1"})):
        assert text in add_snmp(admin, sid, **fields).text, fields
    with db.get() as conn:
        assert "snmp" not in systems.accesses(conn, sid)
    assert "Der Zugang ist gespeichert" in add_snmp(admin, sid, mac="00-11-32-AA-BB-CC", auth="SHA", priv="AES").text
    with db.get() as conn:
        access = systems.accesses(conn, sid)["snmp"]
        assert (access["port"], access["username"], access["opts"]["mac"], access["opts"]["auth"]) == (161, USER, "00-11-32-AA-BB-CC", "SHA")
        assert systems.secret_of(conn, sid, "snmp") == AUTH and systems.secret2_of(conn, sid, "snmp") == PRIV
        raw = conn.execute("SELECT secret, options FROM accesses WHERE system_id=? AND kind='snmp'", (sid,)).fetchone()
        assert AUTH not in raw["secret"] and PRIV not in raw["options"] and "Schluessel" not in raw["options"]      # beide verschlüsselt
    html = admin.get(page(sid)).text
    assert AUTH not in html and "Schluessel" not in html and "2. Verbindung prüfen" in html
    # leere Passwörter lassen die gespeicherten, wie sie sind
    add_snmp(admin, sid, secret="", secret2="", mac="")
    with db.get() as conn:
        assert systems.secret_of(conn, sid, "snmp") == AUTH and systems.secret2_of(conn, sid, "snmp") == PRIV
    # «Verbindung prüfen»
    r = admin.post(page(sid), data={"csrf": admin.csrf, "action": "snmp_test"}, follow_redirects=True)
    assert "Die Verbindung steht: Das Gerät hat geantwortet." in r.text and "Zuletzt gelesen:" in r.text
    add_snmp(admin, sid, secret="Falsches-Passwort 9")
    r = admin.post(page(sid), data={"csrf": admin.csrf, "action": "snmp_test"}, follow_redirects=True)
    assert "Die Abfrage ist gescheitert. Das Gerät lehnt das Passwort ab." in r.text and "Authentication failure" in r.text
    # der Zugang verschwindet samt Stand
    admin.post(page(sid), data={"csrf": admin.csrf, "action": "access_delete", "kind": "snmp"})
    assert state(sid) is None
    with db.get() as conn:
        assert conn.execute("SELECT COUNT(*) FROM snmp_state").fetchone()[0] == 0


# --------------------------------------------------------------------------- #
# Lesen
# --------------------------------------------------------------------------- #

def test_geraet_lesen(admin, clean, calls):
    sid = device(admin)
    assert state(sid)["level"] == "pending" and "noch nicht abgefragt" in admin.get("/systeme").text
    assert nas.poll_all() == [sid]
    entry = state(sid)
    assert entry["level"] == "ok" and entry["read"] and not entry["reasons"] and not entry["upgrade"]
    d = entry["data"]
    assert d["system"] == {"name": "muster-nas", "descr": "Linux muster-nas 5.10.55+ #90001 SMP\nmuster x86_64", "uptime": 8640000,
                           "model": "DS-Muster+", "serial": "MUSTER0001", "version": "DSM 7.3-90001", "upgrade": 2}
    assert d["status"] == {"system": 1, "temperature": 41, "power": 1, "fan": 1, "cpu_fan": 1}
    assert len(d["disks"]) == 5 and d["disks"][2] == {"name": "Drive 3", "model": "MUSTER-HDD16T", "type": "SATA", "status": 1, "temperature": 38,
                                                      "bad_sectors": 0, "remain_life": -1, "health": 1}
    assert d["disks"][4] == {"name": "M.2 Drive 1", "model": "MUSTER-NVME800G", "type": "SSD", "status": 1, "temperature": 44,
                             "bad_sectors": -1, "remain_life": 75, "health": 1}
    # die Tabelle der Speicherpools führt auch das Volume; ein ganz zugeteilter Pool ist kein Mangel
    assert d["pools"] == [{"name": "Volume 1", "kind": "volume", "status": 1, "total": 4000000000, "free": 2400000000, "percent": 40.0},
                          {"name": "Storage Pool 1", "kind": "pool", "status": 1, "total": 42949672960, "free": 2147483648, "percent": 95.0}]
    # nur das Volume selbst – nicht die Systempartition und nicht die Ordner, die darunter noch einmal eingeblendet sind
    assert d["volumes"] == [{"mount": "/volume1", "size": 4000000000, "used": 1600000000, "percent": 40.0}]
    assert d["load"] == {"1": 0.52, "5": 0.47, "15": 0.4} and d["cpu"] == 7 and d["mem"]["percent"] == 25.0
    # jede Karte einmal: ohne ihre Brücke «ovs_…» mit derselben Hardware-Adresse und ohne «ovs-system»
    assert entry["interfaces"] == [{"name": "eth0", "mac": "02:00:5e:00:53:01", "up": True}, {"name": "eth1", "mac": "02:00:5e:00:53:02", "up": False}]
    # eine Runde: jede Abfrage ein Aufruf; die Netzwerkkarten kommen nur beim ersten Mal und dann stündlich
    first = calls.read_text().count("\n")
    assert first == 10 and nas.poll(sid) is True and calls.read_text().count("\n") == first + 7
    # die Seiten
    html = admin.get("/systeme").text
    assert "Geräte über SNMP" in html and "DS-Muster+" in html and "/systeme/geraete/{}".format(sid) in html and "41 °C" in html
    html = admin.get("/systeme/geraete/{}".format(sid)).text
    for text in ("DSM 7.3-90001", "MUSTER0001", "100 T 0 h 0 min", "Storage Pool 1", "/volume1", "Drive 4", "MUSTER-HDD16T", "gesund",
                 "02:00:5e:00:53:01", "Über das Netz wecken", "Speicherpools und Volumes", "0.52 · 0.47 · 0.40", "40 %", "M.2 Drive 1", "75 %",
                 "kein Mangel"):
        assert text in html, text
    assert "Update verfügbar" not in html and "class=\"notice warn\"" not in html
    # Verlauf: Temperatur, Last, Prozessor, Arbeitsspeicher jede Runde; Volumes und Platten alle fünf Minuten
    with db.get() as conn:
        names = [r[0] for r in conn.execute("SELECT DISTINCT metric FROM samples WHERE system_id=? ORDER BY metric", (sid,))]
    assert names == ["nas:cpu", "nas:disk:Drive 1", "nas:disk:Drive 2", "nas:disk:Drive 3", "nas:disk:Drive 4", "nas:disk:M.2 Drive 1", "nas:load",
                     "nas:mem", "nas:temp", "nas:vol:/volume1"]
    assert "ovs" not in html and "@behaelter" not in admin.get("/systeme/geraete/{}".format(sid)).text
    html = admin.get("/systeme/geraete/{}?wert=vol:/volume1".format(sid)).text
    assert "Belegung /volume1 (%)" in html and "<svg" in html
    r = admin.post("/systeme/geraete/{}".format(sid), data={"csrf": admin.csrf}, follow_redirects=True)
    assert "Das Gerät ist abgefragt." in r.text
    # die Übersicht zählt das Gerät mit
    assert "Systeme" in admin.get("/").text and nas.counts(db.get().__enter__()) == {"total": 1, "trouble": 0, "down": 0, "upgrade": 0}
    assert admin.get("/systeme/geraete/99999").status_code == 404


def test_stoerungen(admin, clean, monkeypatch):
    sid = device(admin)
    assert nas.poll(sid) is True and incidents(sid) == []
    # ein beeinträchtigter Pool und eine abgestürzte Platte: kritisch, nach zwei Messungen eine Störung
    monkeypatch.setenv("FAKE_SNMP_DEGRADED", "1")
    assert nas.poll(sid) is True
    entry = state(sid)
    assert entry["level"] == "critical" and [(r[0], r[1]) for r in entry["reasons"]] == [("critical", "pool"), ("critical", "disk")]
    assert incidents(sid) == []
    nas.poll(sid)
    assert incidents(sid) == [("snmp_critical", "Storage Pool 1: beeinträchtigt; Platte Drive 4: abgestürzt", True)]
    html = admin.get("/systeme/geraete/{}".format(sid)).text
    assert "Storage Pool 1: beeinträchtigt" in html and "Platte Drive 4: abgestürzt" in html and ">kritisch<" in html
    assert "Gerät meldet einen kritischen Zustand" in admin.get("/stoerungen").text
    # wieder in Ordnung: nach zwei guten Messungen endet die Störung
    monkeypatch.delenv("FAKE_SNMP_DEGRADED")
    nas.poll(sid)
    nas.poll(sid)
    assert incidents(sid) == [("snmp_critical", "Storage Pool 1: beeinträchtigt; Platte Drive 4: abgestürzt", False)]
    # Auffälligkeiten: Lüfter, Platte mit Warnung, volles Volume
    monkeypatch.setenv("FAKE_SNMP_FAN", "1")
    monkeypatch.setenv("FAKE_SNMP_FULL", "1")
    nas.poll(sid)
    entry = state(sid)
    assert entry["level"] == "warning" and [r[1] for r in entry["reasons"]] == ["fan", "health", "volume"]
    html = admin.get("/systeme/geraete/{}".format(sid)).text
    assert "Ein Gehäuselüfter ist gestört." in html and "Platte Drive 2: Warnung" in html and "/volume1 ist zu 95 % belegt." in html
    nas.poll(sid)
    nas.poll(sid)
    assert incidents(sid)[-1][0] == "snmp_warning" and incidents(sid)[-1][2] is True
    assert nas.level_of({"volumes": [{"mount": "/volume1", "percent": 97.0}]})[0] == "critical"
    # die Regeln stehen unter «Meldungen»
    with db.get() as conn:
        assert watch.rules(conn)["snmp_down"]["enabled"] and watch.KINDS["snmp_critical"]["module"] == "systeme"
    assert "Gerät antwortet nicht über SNMP" in admin.get("/admin/meldungen").text


def test_keine_antwort_und_abgelehnt(admin, clean, monkeypatch, calls):
    sid = device(admin)
    nas.poll(sid)
    monkeypatch.setenv("FAKE_SNMP_DOWN", "1")
    for _ in range(3):
        assert nas.poll(sid) is False
    entry = state(sid)
    assert (entry["level"], entry["cause"], entry["error"]) == ("down", "silent", "snmpbulkwalk: Timeout") and entry["read"]      # der letzte Stand bleibt
    assert incidents(sid) == [("snmp_down", "snmpbulkwalk: Timeout", True)]
    html = admin.get("/systeme/geraete/{}".format(sid)).text
    assert "Unter dieser Adresse antwortet kein SNMP-Dienst." in html and "Meldung von snmpbulkwalk: snmpbulkwalk: Timeout" in html
    monkeypatch.delenv("FAKE_SNMP_DOWN")
    nas.poll(sid)
    nas.poll(sid)
    assert incidents(sid) == [("snmp_down", "snmpbulkwalk: Timeout", False)]
    # falsches Passwort der Verschlüsselung: Das Gerät antwortet auf die Anmeldung, dann nicht mehr
    add_snmp(admin, sid, secret2="Anderer-Schluessel 3")
    assert nas.poll(sid) is False and state(sid)["cause"] == "privacy" and state(sid)["level"] == "down"
    assert "Meist stimmt dann das Passwort oder das Verfahren der Verschlüsselung nicht" in admin.get("/systeme/geraete/{}".format(sid)).text
    # abgelehnte Anmeldung: eine Störung sofort, und Maschinist klopft nicht von selbst wieder an
    add_snmp(admin, sid, secret="Falsches-Passwort 9", secret2=PRIV)
    assert nas.poll(sid) is False
    entry = state(sid)
    assert (entry["level"], entry["cause"], entry["paused"]) == ("denied", "auth", True)
    assert incidents(sid)[-1][0] == "snmp_denied" and incidents(sid)[-1][2] is True
    before = calls.read_text()
    with db.get() as conn:      # der Zugang gilt als älter als die Ablehnung
        conn.execute("UPDATE accesses SET changed_at=datetime('now', '-1 hour') WHERE system_id=?", (sid,))
        conn.execute("UPDATE snmp_state SET checked_at=datetime('now', '-1 minute') WHERE system_id=?", (sid,))
    assert nas.poll(sid) is None and calls.read_text() == before
    assert "fragt Maschinist eine Viertelstunde lang nicht von selbst nach" in admin.get("/systeme/geraete/{}".format(sid)).text
    assert nas.poll(sid, force=True) is False and calls.read_text() != before
    # unbekannter Benutzer
    add_snmp(admin, sid, username="fremd")
    assert nas.poll(sid) is False and state(sid)["cause"] == "user"
    # der richtige Zugang hebt alles auf
    add_snmp(admin, sid)
    assert nas.poll(sid) is True and state(sid)["level"] == "ok"


def test_anderes_geraet_und_update(admin, clean, monkeypatch):
    sid = device(admin)
    monkeypatch.setenv("FAKE_SNMP_UPGRADE", "1")
    nas.poll(sid)
    assert state(sid)["upgrade"] and state(sid)["level"] == "ok"            # ein Update ist keine Störung
    html = admin.get("/systeme/geraete/{}".format(sid)).text
    assert "Update verfügbar" in html and "Maschinist meldet das nur" in html
    assert "Geräte-Update verfügbar" in admin.get("/").text
    # ein Gerät, das die Nummern von Synology nicht kennt: nur, was jeder SNMP-Dienst weiss
    monkeypatch.setenv("FAKE_SNMP_GENERIC", "1")
    nas.poll(sid)
    entry = state(sid)
    assert entry["data"]["vendor"] == "" and entry["data"]["disks"] == [] and entry["level"] == "ok" and not entry["upgrade"]
    assert [v["mount"] for v in entry["data"]["volumes"]] == ["/volume1"]
    html = admin.get("/systeme/geraete/{}".format(sid)).text
    assert "nennt die Angaben von Synology nicht" in html and "Speicherpools" not in html and "Linux muster-nas" in html


def test_schritt_11_mit_vorhandenen_zeilen(tmp_path, monkeypatch):
    """Bis 0.14.0 hielt Maschinist jeden Ordner, den eine Synology unter einem Volume einblendet, als eigenes Volume fest.
    Schritt 11 räumt diese Messwerte weg – geprüft über db.init an einer Datenbank auf dem Stand von Schritt 10, in der
    schon Zeilen stehen."""
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "alt.db")
    with monkeypatch.context() as patch:
        patch.setattr(db, "MIGRATIONS", db.MIGRATIONS[:10])
        db.init()
    names = ["nas:vol:/volume1", "nas:vol:/volume2", "nas:vol:/volume1/@behaelter", "nas:vol:/volume1/@anwendungen/alle_freigaben/ablage",
             "nas:temp", "nas:disk:Drive 1", "os:disk:/srv/ablage", "ipmi:FAN1"]
    with db.get() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 10
        conn.execute("INSERT INTO systems (id, name) VALUES (1, 'Altbestand')")
        for number, name in enumerate(names):
            conn.execute("INSERT INTO samples (system_id, metric, res, at, value) VALUES (1, ?, 0, ?, 40)", (name, 1000 + number))
    db.init()
    with db.get() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == len(db.MIGRATIONS) >= 11
        left = [r[0] for r in conn.execute("SELECT metric FROM samples ORDER BY at")]
    assert left == ["nas:vol:/volume1", "nas:vol:/volume2", "nas:temp", "nas:disk:Drive 1", "os:disk:/srv/ablage", "ipmi:FAN1"]


# --------------------------------------------------------------------------- #
# Wecken über das Netz
# --------------------------------------------------------------------------- #

def test_wecken(admin, clean, make_user, monkeypatch):
    assert wol.clean_mac("00-11-32-AA-BB-CC") == "00:11:32:aa:bb:cc" and wol.clean_mac("001132aabbcc") == "00:11:32:aa:bb:cc"
    assert [wol.clean_mac(bad) for bad in ("", "00:11:32", "00:11:32:aa:bb:zz", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")] == [""] * 5
    data = wol.packet("02:00:5e:00:53:01")
    assert data == b"\xff" * 6 + bytes.fromhex("02005e005301") * 16 and len(data) == 102
    assert wol.targets("192.0.2.40") == [("255.255.255.255", 9), ("192.0.2.255", 9), ("192.0.2.40", 9)]
    assert wol.targets("speicher.beispiel.ch") == [("255.255.255.255", 9)] and wol.targets("2001:db8::7") == [("255.255.255.255", 9)]
    with pytest.raises(ValueError):
        wol.packet("keine")
    # das Paket kommt an: ein Empfänger auf diesem Rechner
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(5)
        here = listener.getsockname()
        monkeypatch.setattr(wol, "targets", lambda address="": [here])
        sid = device(admin)
        # ohne Hardware-Adresse geht nichts hinaus
        html = admin.get("/systeme/geraete/{}".format(sid)).text
        assert "Dafür fehlt die Hardware-Adresse" in html and "/wecken" not in html
        r = admin.post("/systeme/geraete/{}/wecken".format(sid), data={"csrf": admin.csrf}, follow_redirects=True)
        assert "Das Paket ging nicht hinaus: keine Hardware-Adresse bekannt" in r.text
        # nach der ersten Lesung: die Karten des Geräts (eth0 und eth1)
        nas.poll(sid)
        assert nas.macs_of(state(sid)) == ["02:00:5e:00:53:01", "02:00:5e:00:53:02"]
        r = admin.post("/systeme/geraete/{}/wecken".format(sid), data={"csrf": admin.csrf}, follow_redirects=True)
        assert "Das Paket zum Wecken ist hinausgegangen." in r.text
        got = {listener.recvfrom(200)[0] for _ in range(2 * wol.REPEAT)}
        assert got == {wol.packet("02:00:5e:00:53:01"), wol.packet("02:00:5e:00:53:02")}
        with db.get() as conn:
            rows = db.all_(conn, "SELECT action, ok, detail, system_name FROM audit WHERE action='wol_sent' ORDER BY id")
        assert [(r["ok"], r["detail"]) for r in rows] == [(0, "keine Hardware-Adresse bekannt"), (1, "02:00:5e:00:53:01, 02:00:5e:00:53:02")]
        # eine beim Zugang eingetragene Adresse geht vor
        add_snmp(admin, sid, mac="02:00:5E:00:53:09")
        assert nas.macs_of(state(sid)) == ["02:00:5e:00:53:09"]
        # Rechte: lesen darf zusehen, wecken nur, wer schreiben darf
        reader, nobody = make_user("nasleserin", {"systeme": 1}), make_user("ohnenas", {"ipmi": 2})
        html = reader.get("/systeme/geraete/{}".format(sid)).text
        assert "Storage Pool 1" in html and "/wecken" not in html
        assert reader.post("/systeme/geraete/{}/wecken".format(sid), data={"csrf": reader.csrf}).status_code == 403
        assert nobody.get("/systeme/geraete/{}".format(sid)).status_code == 403
        assert admin.post("/systeme/geraete/{}/wecken".format(sid), data={"csrf": "falsch"}).status_code == 400
