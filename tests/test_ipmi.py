"""Etappe E2: IPMI lesen – gegen ein nachgestelltes ipmitool (tests/fake_ipmitool.py), nie gegen ein echtes Gerät."""
import json

import pytest

from app import bmc, charts, config, db, ipmi, metrics, routes_ipmi, systems, tasks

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
        "FAN X            | 7100.000   | RPM        | ok    | na        | 400.000   | na        | na        | na        | na        \n"     # nur «kritisch»
        "Kern Temp        | 31.000     | degrees C  | ok    | 4.000     | 4.000     | na        | na        | 97.000    | 102.000   \n"
        "eine Zeile ohne Striche\n\n | ohne Namen | x | y\n")}
    assert list(found) == ["CPU Temp", "FAN A", "Vcpu", "Leer", "Unsinn", "PS Status", "PS fehlt", "FAN X", "Kern Temp"]
    # Welche Grenzen es gibt, legt das Gerät fest: Manche Platine führt nur «kritisch» und «nicht behebbar»
    assert found["FAN X"]["limits"] == {"lcr": 400.0} and routes_ipmi.limits(found["FAN X"]) == {"warn": "", "crit": "< 400"}
    assert found["Kern Temp"]["limits"] == {"lnr": 4.0, "lcr": 4.0, "ucr": 97.0, "unr": 102.0}
    assert routes_ipmi.limits(found["Kern Temp"]) == {"warn": "", "crit": "< 4 · > 97"}
    assert routes_ipmi.limits(found["FAN A"]) == {"warn": "< 700 · > 25300", "crit": "< 500 · > 25400"}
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
        "   5 | 10/04/26 | 08:15:00 CET | Unknown #0xff |  | Asserted\n"                           # ipmitool 1.8.19: Jahr zweistellig
        "   b | 01/09/27 | 07:05:00 UTC | Physical Security Chassis Intru | General Chassis intrusion () | Asserted\n"
        "SEL has no entries\n   x | kaputt\n")
    assert [e["record"] for e in events] == ["1", "1a", "3", "4", "5", "b"]
    assert events[4] == {"record": "5", "at": "2026-10-04 08:15:00", "sensor": "Unknown #0xff", "event": "", "direction": "Asserted"}
    assert (events[5]["at"], events[5]["event"]) == ("2027-01-09 07:05:00", "General Chassis intrusion ()")
    assert events[0] == {"record": "1", "at": "2026-11-03 04:12:09", "sensor": "Power Supply #0xc8", "event": "Failure detected", "direction": "Asserted"}
    assert events[1]["at"] == "2026-12-31 23:59:59" and events[2]["at"] == "" and events[3]["direction"] == ""


def test_weitere_leser_und_zustand():
    pairs = ipmi.parse_pairs("System Power         : on\nLast Power Event     : ac-failed\n System Power : off\nohne Doppelpunkt\n : leer\n")
    assert pairs == {"System Power": "on", "Last Power Event": "ac-failed"}                               # der erste Wert gilt
    assert ipmi.parse_power("    Instantaneous power reading:                   128 Watts\n") == 128
    assert ipmi.parse_power("DCMI request failed") is None
    assert ipmi.parse_power("Instantaneous power reading:    0 Watts\n    Power reading state is:    deactivated\n") is None    # misst nicht
    assert ipmi.parse_power("Instantaneous power reading:    0 Watts\n    Power reading state is:    activated\n") == 0
    assert ipmi.parse_states("PS1 Status | C4h | ok  | 10.1 | Presence detected\nkaputt\nFAN3 | 43h | ns  | 29.3 | No Reading\n") == {
        "PS1 Status": {"entity": "10.1", "state": "ok", "text": "Presence detected"},
        "FAN3": {"entity": "29.3", "state": "ns", "text": "No Reading"}}

    def sensor(name, status, kind="temperature"):
        return {"name": name, "status": status, "kind": kind, "value": 1.0}

    assert ipmi.health([sensor("A", "ok"), sensor("B", "na")], {}) == ("ok", [])
    assert ipmi.health([sensor("A", "ok"), sensor("B", "nc")], {}) == ("warning", ["B"])
    assert ipmi.health([sensor("A", "nc"), sensor("B", "cr"), sensor("C", "nr")], {}) == ("critical", ["B", "C", "A"])
    assert ipmi.health([sensor("A", "ok")], {"Cooling/Fan Fault": "true", "Drive Fault": "false"}) == ("critical", ["Cooling/Fan Fault"])
    def state(entity, text, kind="ok"):
        return {"entity": entity, "state": kind, "text": text}

    marked = ipmi.with_states(
        [{"name": n, "kind": "discrete", "status": "", "raw": "0x1"} for n in ("PS1", "PS2", "PS3", "PS4", "Intru", "VBAT", "Fremd")]
        + [{"name": "CPU", "kind": "temperature", "status": "ok"}],
        {"PS1": state("10.1", "Presence detected"), "PS2": state("10.2", "Presence detected, Failure detected"),
         "PS3": state("10.3", "Predictive failure"), "PS4": state("10.4", "No Reading", "ns"), "Intru": state("23.0", "General Chassis intrusion"),
         "VBAT": state("40.0", "Presence Detected"), "CPU": state("3.1", "39 degrees C")})
    assert [(m["kind"], m["status"], m.get("text")) for m in marked] == [
        ("supply", "ok", "Presence detected"), ("supply", "cr", "Presence detected, Failure detected"), ("supply", "nc", "Predictive failure"),
        ("supply", "na", ""), ("discrete", "", "General Chassis intrusion"), ("discrete", "", "Presence Detected"),
        ("discrete", "", None), ("temperature", "ok", None)]        # nur die Baugruppe «Netzteil» wird bewertet


def test_aufruf_ohne_passwort_auf_der_befehlszeile(tmp_path, monkeypatch):
    line = ipmi.command_line(dict(ACCESS, options={"privilege": "USER"}), ["chassis", "status"])
    assert ipmi.cause_of("> RAKP 2 HMAC is invalid") == "password" and ipmi.cause_of("alles gut") == "" and ipmi.cause_of(None) == ""
    assert line[1:] == ["-I", "lanplus", "-H", "192.0.2.7", "-p", "623", "-U", "maschinist", "-E", "-L", "USER", "-N", "3", "-R", "2",
                        "chassis", "status"]
    assert ipmi.command_line(dict(ACCESS, options={"privilege": "Root"}), [])[11] == "OPERATOR"          # Unbekanntes: die Vorgabe
    log = tmp_path / "aufrufe.txt"
    monkeypatch.setenv("FAKE_IPMI_LOG", str(log))
    assert ipmi.chassis(ACCESS, SECRET)["System Power"] == "on"
    assert SECRET not in log.read_text() and "-E" in log.read_text()
    assert "nachgestellt" in ipmi.version()
    # Ohne Sitzung sagt ipmitool nur «Unable to establish»; die Ursache nennt erst die ausführliche Ausgabe (-v) –
    # darum läuft die erste Abfrage jeder Runde ausführlich, und ein einziger Versuch genügt
    for secret, access, cause in (("falsch", ACCESS, "password"), (SECRET, dict(ACCESS, username="fremd"), "user"),
                                  (SECRET, dict(ACCESS, options={"privilege": "ADMINISTRATOR"}), "privilege"),
                                  (SECRET, dict(ACCESS, address="192.0.2.99"), "")):
        before = log.read_text().count("\n")
        with pytest.raises(ipmi.IpmiError) as info:
            ipmi.chassis(access, secret)
        assert "Unable to establish IPMI v2 / RMCP+ session" in str(info.value) and info.value.cause == cause
        assert log.read_text().count("\n") == before + 1
    with pytest.raises(ipmi.IpmiError) as info:               # ohne -v nennt ipmitool den Grund nicht
        ipmi.sensors(ACCESS, "falsch")
    assert str(info.value) == "Error: Unable to establish IPMI v2 / RMCP+ session" and info.value.cause == ""
    assert "falsch" not in log.read_text() and " -v chassis status" in log.read_text() and "-vv" not in log.read_text()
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
    assert [(s["name"], s["text"]) for s in groups["discrete"]] == [("VBAT", "Presence Detected"), ("Chassis Intru", "")]
    assert [s["name"] for s in groups["absent"]] == ["P1-DIMMB1 Temp", "FAN3"]
    with db.get() as conn:
        names = metrics.metrics(conn, sid)
        assert len(names) == 10 and "ipmi:CPU1 Temp" in names and "ipmi:Stromaufnahme" in names and "ipmi:FAN3" not in names
        assert [e["record"] for e in bmc.events(conn, sid)] == ["1a", "4", "2", "1", "3"]               # jüngste zuerst, ohne Zeit zuletzt
    first = log.read_text().count("\n")
    assert first == 9                         # Gehäuse, Sensoren, Zustände, Strom, Ereignisse, BMC, Hardware, Netzwerk, Lüfter

    # die nächste Runde liest Ereignisse und Hardware nicht schon wieder – und nichts doppelt
    assert bmc.poll(sid) is True
    assert log.read_text().count("\n") == first + 4
    assert bmc.poll(sid, force=True) is True and log.read_text().count("\n") == first + 4 + 9
    with db.get() as conn:
        assert conn.execute("SELECT COUNT(*) FROM bmc_events WHERE system_id=?", (sid,)).fetchone()[0] == 5
        assert SECRET not in json.dumps(db.all_(conn, "SELECT * FROM bmc_state"))
    assert SECRET not in log.read_text()


def test_stoerungen(admin, clean, monkeypatch, tmp_path):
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
    assert "Insufficient privilege level" in state(sid)["watts_note"]
    page = admin.get("/ipmi/{}".format(sid)).text
    assert "nicht verfügbar – DCMI request failed because: Insufficient privilege level (d4)" in page and "Rolle «Administrator»" in page
    monkeypatch.delenv("FAKE_IPMI_FAIL")
    monkeypatch.setenv("FAKE_IPMI_NOPOWER", "1")                  # das Gerät antwortet, misst aber nicht: kein Wert statt 0 Watt
    assert bmc.poll(sid) is True and state(sid)["watts"] is None and state(sid)["watts_note"] == "Power reading state is: deactivated"
    assert "nicht verfügbar – Power reading state is: deactivated" in admin.get("/ipmi/{}".format(sid)).text
    with db.get() as conn:
        assert not conn.execute("SELECT 1 FROM samples WHERE metric='ipmi:Stromaufnahme' AND value=0").fetchone()
    monkeypatch.delenv("FAKE_IPMI_NOPOWER")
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
    log = tmp_path / "versuche.txt"
    monkeypatch.setenv("FAKE_IPMI_LOG", str(log))
    assert bmc.poll(sid) is False and state(sid)["cause"] == "password" and "RAKP 2 HMAC is invalid" in state(sid)["error"]
    assert log.read_text().count("\n") == 1                     # ein einziger Versuch am BMC, kein Nachfragen
    page = admin.get("/ipmi/{}".format(sid)).text
    assert "Der BMC lehnt das Passwort ab" in page and "Der BMC lehnt das Passwort ab" in admin.get("/ipmi").text
    assert state(sid)["level"] == "denied" and "Anmeldung abgelehnt" in page and "Der BMC antwortet nicht" not in page
    assert "Meldung: RAKP 2 HMAC is invalid" in page
    with db.get() as conn:
        assert bmc.counts(conn)["down"] == 1
    assert "erst in einer Viertelstunde wieder" in page
    # Abgelehnt: Maschinist klopft nicht jede Minute wieder an (ein BMC sperrt das Konto nach wenigen Fehlversuchen) …
    with db.get() as conn:
        conn.execute("UPDATE accesses SET changed_at=datetime('now', '-1 hour') WHERE system_id=?", (sid,))
    assert bmc.poll(sid) is None and bmc.poll(sid) is None and log.read_text().count("\n") == 1
    assert bmc.poll(sid, force=True) is False and log.read_text().count("\n") == 2      # … ausser auf Knopfdruck,
    with db.get() as conn:                                                                # nach einer Viertelstunde
        conn.execute("UPDATE bmc_state SET checked_at=datetime('now', '-16 minutes') WHERE system_id=?", (sid,))
    assert bmc.poll(sid) is False and bmc.poll(sid) is None and log.read_text().count("\n") == 3
    with db.get() as conn:                                                                # oder sobald der Zugang geändert ist
        conn.execute("UPDATE accesses SET changed_at=datetime('now', '+1 second') WHERE system_id=?", (sid,))
    assert bmc.poll(sid) is False and log.read_text().count("\n") == 4
    with db.get() as conn:
        conn.execute("UPDATE accesses SET changed_at=datetime('now', '+1 hour') WHERE system_id=?", (sid,))
    monkeypatch.delenv("FAKE_IPMI_LOG")
    monkeypatch.setenv("FAKE_IPMI_DOWN", "1")                     # niemand antwortet, und zwar erst nach langem Warten
    monkeypatch.setenv("FAKE_IPMI_SLOW", "0.3")
    monkeypatch.setattr(bmc, "SILENT_AFTER", 0.2)
    assert bmc.poll(sid) is False and state(sid)["cause"] == "silent"
    assert "Unter dieser Adresse antwortet kein BMC" in admin.get("/ipmi/{}".format(sid)).text
    monkeypatch.delenv("FAKE_IPMI_DOWN")
    monkeypatch.delenv("FAKE_IPMI_SLOW")
    with db.get() as conn:
        conn.execute("UPDATE accesses SET secret=? WHERE system_id=?", (systems.vault.encrypt(SECRET, "access:{}:bmc".format(sid)), sid))
    assert bmc.poll(sid) is True and state(sid)["cause"] == ""    # sobald es wieder geht, ist die Ursache weg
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
    assert "&lt; 0 · &gt; 85" in r.text and "Presence Detected" in r.text       # Grenzen und Zustände, wie das Gerät sie führt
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


def test_schritte_4_bis_6_mit_vorhandenen_zeilen(tmp_path, monkeypatch):
    """Bis 0.3.0 standen Ereignisse von ipmitool 1.8.19 ohne Zeit da, und 0 Watt galt als Messwert. Die Schritte 4 und 5
    räumen das weg, Schritt 6 ergänzt die Ursache – geprüft über db.init an einer Datenbank auf dem Stand von Schritt 3,
    in der schon Zeilen stehen."""
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "alt.db")
    with monkeypatch.context() as patch:
        patch.setattr(db, "MIGRATIONS", db.MIGRATIONS[:3])
        db.init()
    with db.get() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
        conn.execute("INSERT INTO systems (id, name) VALUES (1, 'Altbestand')")
        conn.execute("INSERT INTO bmc_state (system_id, ok, power, health, watts, events_at) VALUES (1, 1, 'on', 'ok', 0, datetime('now'))")
        conn.execute("INSERT INTO bmc_events (system_id, record, at, sensor, event, direction) VALUES (1, 'c', '', 'Unknown #0xff', '', 'Asserted')")
        for metric, value in (("ipmi:Stromaufnahme", 0), ("ipmi:Stromaufnahme", 131), ("ipmi:FAN3", 0)):
            conn.execute("INSERT INTO samples (system_id, metric, res, at, value) VALUES (1, ?, 0, ?, ?)", (metric, int(value) + 1, value))
    db.init()
    with db.get() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == len(db.MIGRATIONS) >= 7
        state = dict(conn.execute("SELECT * FROM bmc_state").fetchone())
        # Schritt 4: Ereignisse weg, damit sie mit Zeit neu gelesen werden; der übrige Stand bleibt
        assert conn.execute("SELECT COUNT(*) FROM bmc_events").fetchone()[0] == 0 and state["events_at"] is None and state["power"] == "on"
        # Schritt 5: 0 Watt war nie ein Messwert; ein Lüfter mit 0 RPM bleibt
        assert state["watts"] is None
        assert [tuple(r) for r in conn.execute("SELECT metric, value FROM samples ORDER BY metric, value")] == [
            ("ipmi:FAN3", 0.0), ("ipmi:Stromaufnahme", 131.0)]
        # Schritt 6 und 7: neue Spalten mit Vorgabe, das System bleibt
        assert state["cause"] == ""
        row = dict(conn.execute("SELECT name, watch_ping, watch_ports, maintenance_until FROM systems").fetchone())
        assert row == {"name": "Altbestand", "watch_ping": 0, "watch_ports": "", "maintenance_until": None}
