"""Etappe E2: IPMI lesen – gegen ein nachgestelltes ipmitool (tests/fake_ipmitool.py), nie gegen ein echtes Gerät."""
import json

import pytest

from app import bmc, charts, config, db, ipmi, metrics, systems, tasks

from .test_systeme import SECRET, add_bmc, add_system

ACCESS = {"address": "192.0.2.7", "port": 623, "username": "maschinist", "options": {}}


def server(admin, name="Server IPMI", address="192.0.2.7", **more):
    """Ein System mit Zugang zum (nachgestellten) BMC."""
    sid = add_system(admin, name, name.lower().replace(" ", "-") + ".beispiel.lan")
    assert "ist gespeichert" in add_bmc(admin, sid, address=address, **more).text
    return sid


def state(system_id):
    with db.get() as conn:
        return bmc.state(conn, system_id)


# --------------------------------------------------------------------------- #
# Leser
# --------------------------------------------------------------------------- #

def test_sensoren_lesen():
    found = {s["name"]: s for s in ipmi.parse_sensors(
        "CPU Temp         | 45.000     | degrees C  | ok    | 0.000     | 0.000     | 0.000     | 95.000    | 100.000   | 100.000\n"
        "FAN A            | 400.000    | RPM        | nc    | 300.000   | 500.000   | 700.000   | 25300.000 | 25400.000 | 25500.000\n"
        "Vcpu             | 1.816      | Volts      | CR    | na        | 1.240     | na        | na        | 1.800     | na\n"
        "Leer             | na         |            | na    | na        | na        | na        | na        | na        | na\n"
        "Unsinn           | 12.000     | degrees C  | seltsam | na | na | na | na | na | na\n"
        "PS Status        | 0x1        | discrete   | 0x0100| na        | na        | na        | na        | na        | na\n"
        "PS fehlt         | na         | discrete   | na    | na        | na        | na        | na        | na        | na\n"
        "eine Zeile ohne Striche\n\n | ohne Namen | x | y\n")}
    assert list(found) == ["CPU Temp", "FAN A", "Vcpu", "Leer", "Unsinn", "PS Status", "PS fehlt"]
    cpu = found["CPU Temp"]
    assert (cpu["kind"], cpu["value"], cpu["status"], cpu["limits"]["unc"], cpu["limits"]["ucr"]) == ("temperature", 45.0, "ok", 95.0, 100.0)
    assert (found["FAN A"]["kind"], found["FAN A"]["status"]) == ("fan", "nc")
    assert (found["Vcpu"]["status"], found["Vcpu"]["limits"]) == ("cr", {"lcr": 1.24, "ucr": 1.8})      # fehlende Grenzen fallen weg
    assert (found["Leer"]["value"], found["Leer"]["status"], found["Leer"]["unit"]) == (None, "na", "")
    assert found["Unsinn"]["status"] == "na"                                                             # unbekannter Zustand zählt nicht als Alarm
    assert (found["PS Status"]["kind"], found["PS Status"]["raw"], found["PS Status"]["status"]) == ("discrete", "0x1", "")
    assert found["PS fehlt"]["status"] == "na"


def test_ereignisse_lesen():
    events = ipmi.parse_events(
        "   1 | 11/03/2026 | 04:12:09 | Power Supply #0xc8 | Failure detected | Asserted\n"
        "  1a | 12/31/2026 | 23:59:59 CET | Memory #0xff | Correctable ECC | Asserted\n"         # neuere Fassungen nennen die Zeitzone
        "   3 | Pre-Init  |0000000041| Physical Security #0xaa | General Chassis intrusion | Asserted\n"
        "   4 | 01/02/2027 | 00:00:01 | Fan #0x41 | Lower Critical going low\n"                   # ohne Richtung
        "SEL has no entries\n   x | kaputt\n")
    assert [e["record"] for e in events] == ["1", "1a", "3", "4"]
    assert events[0] == {"record": "1", "at": "2026-11-03 04:12:09", "sensor": "Power Supply #0xc8", "event": "Failure detected", "direction": "Asserted"}
    assert events[1]["at"] == "2026-12-31 23:59:59" and events[2]["at"] == "" and events[3]["direction"] == ""


def test_weitere_leser_und_zustand():
    pairs = ipmi.parse_pairs("System Power         : on\nLast Power Event     : ac-failed\n System Power : off\nohne Doppelpunkt\n : leer\n")
    assert pairs == {"System Power": "on", "Last Power Event": "ac-failed"}                               # der erste Wert gilt
    assert ipmi.parse_power("    Instantaneous power reading:                   128 Watts\n") == 128
    assert ipmi.parse_power("DCMI request failed") is None
    assert ipmi.parse_states("PS1 Status | C4h | ok  | 10.1 | Presence detected\nkaputt\n") == {"PS1 Status": "Presence detected"}

    def sensor(name, status, kind="temperature"):
        return {"name": name, "status": status, "kind": kind, "value": 1.0}

    assert ipmi.health([sensor("A", "ok"), sensor("B", "na")], {}) == ("ok", [])
    assert ipmi.health([sensor("A", "ok"), sensor("B", "nc")], {}) == ("warning", ["B"])
    assert ipmi.health([sensor("A", "nc"), sensor("B", "cr"), sensor("C", "nr")], {}) == ("critical", ["B", "C", "A"])
    assert ipmi.health([sensor("A", "ok")], {"Cooling/Fan Fault": "true", "Drive Fault": "false"}) == ("critical", ["Cooling/Fan Fault"])
    supplies = ipmi.with_supplies([{"name": "PS1", "kind": "discrete", "status": "", "raw": "0x1"}, {"name": "PS2", "kind": "discrete", "status": ""},
                                   {"name": "PS3", "kind": "discrete", "status": ""}, {"name": "Intru", "kind": "discrete", "status": ""}],
                                  {"PS1": "Presence detected", "PS2": "Presence detected, Failure detected", "PS3": "Predictive failure"})
    assert [(s["kind"], s["status"]) for s in supplies] == [("supply", "ok"), ("supply", "cr"), ("supply", "nc"), ("discrete", "")]


def test_aufruf_ohne_passwort_auf_der_befehlszeile(tmp_path, monkeypatch):
    line = ipmi.command_line(dict(ACCESS, options={"privilege": "USER"}), ["chassis", "status"])
    assert line[1:] == ["-I", "lanplus", "-H", "192.0.2.7", "-p", "623", "-U", "maschinist", "-E", "-L", "USER", "-N", "3", "-R", "2",
                        "chassis", "status"]
    assert ipmi.command_line(dict(ACCESS, options={"privilege": "Root"}), [])[11] == "OPERATOR"          # Unbekanntes: die Vorgabe
    log = tmp_path / "aufrufe.txt"
    monkeypatch.setenv("FAKE_IPMI_LOG", str(log))
    assert ipmi.chassis(ACCESS, SECRET)["System Power"] == "on"
    assert SECRET not in log.read_text() and "-E" in log.read_text()
    assert "nachgestellt" in ipmi.version()
    for secret, access, text in (("falsch", ACCESS, "RAKP 2 HMAC is invalid"),
                                 (SECRET, dict(ACCESS, address="192.0.2.99"), "Unable to establish"),
                                 (SECRET, dict(ACCESS, options={"privilege": "ADMINISTRATOR"}), "Privilege Level")):
        with pytest.raises(ipmi.IpmiError) as info:
            ipmi.chassis(access, secret)
        assert text in str(info.value)
    monkeypatch.setattr(config, "IPMITOOL_BIN", "/gibt/es/nicht/ipmitool")
    with pytest.raises(ipmi.IpmiError):
        ipmi.sensors(ACCESS, SECRET)
    assert ipmi.version() == ""


# --------------------------------------------------------------------------- #
# Abfrage
# --------------------------------------------------------------------------- #

def test_abfrage_haelt_den_stand_fest(admin, clean, tmp_path, monkeypatch):
    sid = server(admin)
    assert state(sid)["level"] == "pending" and bmc.poll(99999) is None
    log = tmp_path / "aufrufe.txt"
    monkeypatch.setenv("FAKE_IPMI_LOG", str(log))
    assert bmc.poll(sid) is True
    entry = state(sid)
    assert (entry["level"], entry["ok"], entry["power"], entry["health"], entry["watts"], entry["causes"]) == ("ok", 1, "on", "ok", 131, [])
    assert len(entry["sensors"]) == 15 and entry["chassis"]["Power Restore Policy"] == "always-off"
    assert entry["inventory"]["fru"]["Board Product"] == "X00MUSTER-F" and entry["inventory"]["bmc"]["Firmware Revision"] == "1.74"
    top = bmc.highlights(entry)
    assert (top["hottest"]["name"], top["hottest"]["value"], top["slowest"]["name"], top["fans"]) == ("PCH Temp", 47.0, "FAN2", 2)
    groups = bmc.grouped_sensors(entry)
    assert list(groups["analog"]) == ["temperature", "fan", "voltage"] and len(groups["analog"]["temperature"]) == 5
    assert [(s["name"], s["text"], s["status"]) for s in groups["supplies"]] == [("PS1 Status", "Presence detected", "ok"),
                                                                                 ("PS2 Status", "Presence detected", "ok")]
    assert [s["name"] for s in groups["discrete"]] == ["VBAT", "Chassis Intru"]
    assert [s["name"] for s in groups["absent"]] == ["P1-DIMMB1 Temp", "FAN3"]
    with db.get() as conn:
        names = metrics.metrics(conn, sid)
        assert len(names) == 10 and "ipmi:CPU1 Temp" in names and "ipmi:Stromaufnahme" in names and "ipmi:FAN3" not in names
        assert [e["record"] for e in bmc.events(conn, sid)] == ["1a", "2", "1", "3"]                    # jüngste zuerst, ohne Zeit zuletzt
    first = log.read_text().count("\n")
    assert first == 7                         # Gehäuse, Sensoren, Netzteile, Strom, Ereignisse, BMC, Hardware

    # die nächste Runde liest Ereignisse und Hardware nicht schon wieder – und nichts doppelt
    assert bmc.poll(sid) is True
    assert log.read_text().count("\n") == first + 4
    assert bmc.poll(sid, force=True) is True and log.read_text().count("\n") == first + 4 + 7
    with db.get() as conn:
        assert conn.execute("SELECT COUNT(*) FROM bmc_events WHERE system_id=?", (sid,)).fetchone()[0] == 4
        assert SECRET not in json.dumps(db.all_(conn, "SELECT * FROM bmc_state"))
    assert SECRET not in log.read_text()


def test_stoerungen(admin, clean, monkeypatch):
    sid = server(admin)
    monkeypatch.setenv("FAKE_IPMI_HOT", "1")
    assert bmc.poll(sid) is True
    entry = state(sid)
    assert entry["level"] == "critical" and entry["causes"] == ["CPU1 Temp", "FAN2", "Cooling/Fan Fault"]
    monkeypatch.delenv("FAKE_IPMI_HOT")
    monkeypatch.setenv("FAKE_IPMI_PSU", "1")
    assert bmc.poll(sid) is True and state(sid)["causes"] == ["PS2 Status"] and state(sid)["level"] == "critical"
    monkeypatch.delenv("FAKE_IPMI_PSU")

    monkeypatch.setenv("FAKE_IPMI_OFF", "1")                      # ausgeschaltet: der BMC antwortet, die Sensoren ruhen
    assert bmc.poll(sid) is True
    entry = state(sid)
    assert (entry["power"], entry["level"], entry["watts"]) == ("off", "ok", 7) and bmc.highlights(entry)["slowest"]["name"] == "FAN1"
    monkeypatch.delenv("FAKE_IPMI_OFF")

    monkeypatch.setenv("FAKE_IPMI_FAIL", "dcmi")                  # nicht jede Platine nennt die Stromaufnahme
    assert bmc.poll(sid) is True and state(sid)["watts"] is None and state(sid)["level"] == "ok"
    monkeypatch.setenv("FAKE_IPMI_FAIL", "sdr")                   # ohne Auskunft zu den Netzteilen geht es weiter
    assert bmc.poll(sid) is True and bmc.grouped_sensors(state(sid))["supplies"] == []
    monkeypatch.setenv("FAKE_IPMI_FAIL", "sensor")
    assert bmc.poll(sid) is False and "Get Device ID command failed" in state(sid)["error"]
    monkeypatch.delenv("FAKE_IPMI_FAIL")

    assert bmc.poll(sid) is True
    monkeypatch.setenv("FAKE_IPMI_DOWN", "1")                     # keine Antwort: der letzte Stand bleibt stehen
    assert bmc.poll(sid) is False
    entry = state(sid)
    assert (entry["level"], entry["ok"], entry["health"], entry["power"]) == ("down", 0, "ok", "on")
    assert "Unable to establish" in entry["error"] and len(entry["sensors"]) == 15 and entry["read_at"]
    with db.get() as conn:
        assert bmc.counts(conn) == {"total": 1, "trouble": 0, "down": 1}
    monkeypatch.delenv("FAKE_IPMI_DOWN")

    with db.get() as conn:                                        # falsches Passwort am Gerät
        conn.execute("UPDATE accesses SET secret=? WHERE system_id=?", (systems.vault.encrypt("anders", "access:{}:bmc".format(sid)), sid))
    assert bmc.poll(sid) is False and "RAKP 2 HMAC is invalid" in state(sid)["error"]
    with db.get() as conn:                                        # ein Wert, der sich nicht entschlüsseln lässt
        conn.execute("UPDATE accesses SET secret='v1:kaputt' WHERE system_id=?", (sid,))
    assert bmc.poll(sid) is False and "nicht lesen" in state(sid)["error"]


def test_alle_abfragen_und_eine_zugleich(admin, clean):
    first, second = server(admin, "Erster"), server(admin, "Zweiter", address="192.0.2.8")
    silent = server(admin, "Stumm", address="192.0.2.99")
    add_system(admin, "Ohne BMC")
    assert sorted(bmc.poll_all()) == sorted([first, second, silent])              # der Zeitgeber steht: läuft gleich hier
    assert [state(i)["level"] for i in (first, second, silent)] == ["ok", "ok", "down"]
    assert "ipmi" in [t["name"] for t in tasks.PERIODIC] and "verdichten" in [t["name"] for t in tasks.PERIODIC]
    with bmc._lock:
        bmc._busy.add(first)
    try:
        assert bmc.poll(first) is None                                              # läuft schon: keine zweite daneben
    finally:
        bmc._busy.discard(first)
    with db.get() as conn:
        assert bmc.counts(conn) == {"total": 3, "trouble": 0, "down": 1}
        assert [e["name"] for e in bmc.overview(conn)] == ["Erster", "Stumm", "Zweiter"]


# --------------------------------------------------------------------------- #
# Seiten
# --------------------------------------------------------------------------- #

def test_seiten(admin, clean, make_user, monkeypatch):
    assert "Noch kein System mit Zugang zum BMC" in admin.get("/ipmi").text
    sid = server(admin)
    plain = add_system(admin, "Ohne Zugang")
    html = admin.get("/ipmi").text
    assert "Server IPMI" in html and "noch nicht abgefragt" in html and "<h2>Ohne Zugang</h2>" not in html
    assert admin.get("/ipmi/{}".format(plain)).status_code == 404 and admin.get("/ipmi/99999").status_code == 404

    r = admin.post("/ipmi/{}".format(sid), data={"csrf": admin.csrf})
    assert "Der BMC ist abgefragt" in r.text
    for text in ("in Ordnung", "eingeschaltet", "Temperaturen", "CPU1 Temp", "39 °C", "&gt; 85", "&gt; 90", "Lüfter", "3100 RPM",
                 "&lt; 700 · &gt; 25300", "&lt; 500 · &gt; 25400", "Spannungen", "12.192 V", "Netzteile und Strom", "Presence detected", "131 W",
                 "Ereignisse des Geräts", "Correctable ECC", "2026-12-01 23:59:59", "ohne Zeit", "Hardware", "X00MUSTER-F",
                 "ZM00MUSTER0001", "Weitere Sensoren ohne Messwert: 4", "<svg class=\"chart\"", "Punkte: 1"):
        assert text in r.text, text
    assert "&lt; 0" not in r.text                                   # untere Grenzen, die alle null sind, fallen weg
    fan = admin.get("/ipmi/{}?wert=FAN1&zeit=7d".format(sid)).text
    assert '<option value="FAN1" selected>' in fan and '<option value="7d" selected>' in fan and "noch keine Messwerte" in fan
    assert '<option value="PCH Temp" selected>' in admin.get("/ipmi/{}?wert=gibtesnicht&zeit=quatsch".format(sid)).text
    card = admin.get("/ipmi").text
    assert "47 °C" in card and "PCH Temp" in card and "Lüfter: 2" in card and "ab 2900 RPM" in card and "131 W" in card
    dash = admin.get("/").text
    assert "Systeme</span><b>1</b>" in dash and "ohne Antwort" not in dash

    monkeypatch.setenv("FAKE_IPMI_HOT", "1")
    r = admin.post("/ipmi/{}".format(sid), data={"csrf": admin.csrf})
    assert "kritisch" in r.text and "Auffällig: CPU1 Temp, FAN2, Cooling/Fan Fault" in r.text and "nicht behebbar" in r.text
    assert "mit Warnung oder kritisch</span><b>1</b>" in admin.get("/").text
    monkeypatch.delenv("FAKE_IPMI_HOT")
    monkeypatch.setenv("FAKE_IPMI_DOWN", "1")
    r = admin.post("/ipmi/{}".format(sid), data={"csrf": admin.csrf})
    assert "Der BMC antwortet nicht." in r.text and "Unable to establish" in r.text and "letzte Stand vom" in r.text
    assert "keine Antwort" in admin.get("/ipmi").text and "ohne Antwort</span><b>1</b>" in admin.get("/").text
    monkeypatch.delenv("FAKE_IPMI_DOWN")

    reader, nobody = make_user("ipmileser", {"ipmi": 1}), make_user("ohneipmi", {"systeme": 2})
    assert reader.get("/ipmi").status_code == 200 and "CPU1 Temp" in reader.get("/ipmi/{}".format(sid)).text
    assert "Der BMC ist abgefragt" in reader.post("/ipmi/{}".format(sid), data={"csrf": reader.csrf}).text      # lesen heisst auch: neu lesen
    assert nobody.get("/ipmi").status_code == 403 and nobody.get("/ipmi/{}".format(sid)).status_code == 403
    assert nobody.post("/ipmi/{}".format(sid), data={"csrf": nobody.csrf}).status_code == 403
    assert admin.post("/ipmi/{}".format(sid), data={}).status_code == 400                                      # ohne Token
    monkeypatch.setattr(config, "IPMITOOL_BIN", "/gibt/es/nicht/ipmitool")
    assert "ist auf diesem Rechner nicht installiert" in admin.get("/ipmi").text


def test_zugang_weg_stand_weg(admin, clean):
    sid = server(admin)
    assert bmc.poll(sid) is True
    admin.post("/admin/systeme/{}".format(sid), data={"csrf": admin.csrf, "action": "access_delete", "kind": "bmc"})
    with db.get() as conn:
        assert bmc.state(conn, sid) is None and not conn.execute("SELECT 1 FROM bmc_state").fetchone()
        assert metrics.metrics(conn, sid)                                         # der Verlauf bleibt
    admin.post("/admin/systeme/{}".format(sid), data={"csrf": admin.csrf, "action": "delete"})
    with db.get() as conn:
        for table in ("samples", "bmc_events", "bmc_state"):
            assert conn.execute("SELECT COUNT(*) FROM {}".format(table)).fetchone()[0] == 0, table


# --------------------------------------------------------------------------- #
# Messwerte und Grafik
# --------------------------------------------------------------------------- #

def test_messwerte_verdichten(admin, clean):
    sid = add_system(admin, "Messreihe")
    now = 1_800_000_000
    with db.get() as conn:
        for minute in range(0, 180):                                # drei Stunden, jede Minute ein Wert: 0, 1, 2 …
            metrics.store(conn, sid, {"ipmi:Probe": minute, "ipmi:Leer": None}, at=now - (179 - minute) * 60)
        metrics.store(conn, sid, {"ipmi:Probe": 500}, at=now - 3 * 86400)          # älter als zwei Tage
        metrics.store(conn, sid, {"ipmi:Probe": 900}, at=now - 800 * 86400)        # älter als zwei Jahre
        assert metrics.metrics(conn, sid) == ["ipmi:Probe"]
        assert len(metrics.series(conn, sid, "ipmi:Probe", "6h", now)) == 180
        assert metrics.compact(conn, now) == 2                                      # die zwei alten Messungen sind weg
        raw = conn.execute("SELECT COUNT(*) FROM samples WHERE res=0").fetchone()[0]
        five = conn.execute("SELECT at, value FROM samples WHERE res=300 ORDER BY at").fetchall()
        hour = conn.execute("SELECT COUNT(*) FROM samples WHERE res=3600").fetchone()[0]
        assert raw == 180 and 36 <= len(five) <= 37 and 3 <= hour <= 4
        assert all(at % 300 == 0 for at, _ in five)
        whole = [value for _, value in five[1:-1]]                                  # ganze Abschnitte: Mittel aus fünf Werten
        assert all(abs((b - a) - 5) < 1e-9 for a, b in zip(whole, whole[1:]))
        again = conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0]
        metrics.compact(conn, now)
        assert conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0] == again  # beliebig oft, gleiches Ergebnis
        week = metrics.series(conn, sid, "ipmi:Probe", "7d", now)
        assert len(week) == len(five) and metrics.series(conn, sid, "ipmi:Probe", "quatsch", now) == metrics.series(conn, sid, "ipmi:Probe", "24h", now)
        # mehr Punkte, als eine Grafik zeichnet: gemittelt, in der richtigen Reihenfolge
        for second in range(0, 6 * 3600, 30):
            metrics.store(conn, sid, {"ipmi:Dicht": second}, at=now - 6 * 3600 + second)
        dense = metrics.series(conn, sid, "ipmi:Dicht", "6h", now)
        assert len(dense) <= metrics.POINTS and dense == sorted(dense) and dense[0][1] < dense[-1][1]


def test_grafik():
    assert charts.line([], 0, 100) == ""
    points = [(1000 + i * 60, 40 + i) for i in range(10)] + [(1000 + 3600 + i * 60, 60 + i) for i in range(5)]
    svg = str(charts.line(points, 1000, 1000 + 2 * 3600, marks=[(55, "warn"), (500, "crit")], label="CPU <Temp>"))
    assert svg.startswith('<svg class="chart"') and svg.endswith("</svg>") and 'aria-label="CPU &lt;Temp&gt;"' in svg
    assert svg.count('class="limit warn"') == 1 and "limit crit" not in svg         # nur Grenzen, die in den Bereich fallen
    path = svg.split('class="line" d="')[1].split('"')[0]
    assert path.count("M") == 2 and path.count("L") == 13                           # die Linie bricht an der Lücke ab
    assert "style=" not in svg and "<script" not in svg
    single = str(charts.line([(50, 7.5)], 0, 100))
    assert "<circle" in single and ">7<" in single or ">8<" in single or ">7.5<" in single
