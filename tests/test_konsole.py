"""Etappe E5: Textkonsole (Serial over LAN) – gegen die Konsole des nachgestellten ipmitool, nie gegen ein echtes Gerät."""
import base64
import http.client
import json
import re
import socket
import threading
import time

import pytest
import uvicorn

from app import bmc, console, db, routes_console
from app.main import app

from .test_ipmi import server
from .test_schalten import device, remembered      # noqa: F401 (Fixtures)
from .test_systeme import add_bmc, add_system


@pytest.fixture(autouse=True)
def _no_sessions():
    """Keine Konsole überlebt ihren Test."""
    yield
    console.close_all()
    console._sessions.clear()
    console._info.clear()


def wait(check, seconds=5.0):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if check():
            return True
        time.sleep(0.02)
    return bool(check())


def here(sid, more=""):
    return "/ipmi/{}/konsole{}".format(sid, more)


def start(admin, sid, action="start"):
    return admin.post(here(sid), data={"csrf": admin.csrf, "action": action}, follow_redirects=True)


def type_in(client, sid, data, **headers):
    return client.post(here(sid, "/eingabe"), content=data, headers=dict({"X-CSRF-Token": client.csrf}, **headers))


def last_audit(count=1):
    with db.get() as conn:
        return [(r["action"], r["ok"], r["detail"]) for r in db.all_(conn, "SELECT action, ok, detail FROM audit ORDER BY id DESC LIMIT ?", (count,))]


def events(body):
    """Ereignisstrom -> [(Name, Nummer, Daten)]"""
    found = []
    for block in body.split("\n\n"):
        fields = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line and not line.startswith(":"))
        if "event" in fields:
            found.append((fields["event"], int(fields["id"]) if "id" in fields else None, fields.get("data", "")))
    return found


# --------------------------------------------------------------------------- #
# Öffnen, tippen, trennen
# --------------------------------------------------------------------------- #

def test_oeffnen_tippen_trennen(admin, clean, remembered):      # noqa: F811
    sid = server(admin, "Server Konsole")
    r = admin.get(here(sid))
    assert "Die Konsole ist nicht verbunden" in r.text and "<title>Server Konsole · Textkonsole</title>" in r.text
    # das Fenster zeigt nur die Konsole und ihre Befehle: kein Menü, keine Fusszeile, keine Anleitung von Maschinist
    assert 'class="mainnav"' not in r.text and 'class="footer"' not in r.text and "GRUB_" not in r.text and "/admin/" not in r.text
    assert 'href="/ipmi/{}/konsole/anleitung" target="_blank"'.format(sid) in r.text
    guide = admin.get(here(sid, "/anleitung"))        # die Anleitung ist eine gewöhnliche Seite von Maschinist
    assert guide.status_code == 200 and 'class="mainnav"' in guide.text and "GRUB_SERIAL_COMMAND" in guide.text
    assert "Anleitung: Was am Server einzustellen ist" in guide.text and "unsafe-inline" not in guide.headers["content-security-policy"]
    # nur diese Seite erlaubt Stilangaben in der Seite (für xterm.js); Skripte kommen überall nur vom eigenen Server
    assert "style-src 'self' 'unsafe-inline'" in r.headers["content-security-policy"] and "script-src" not in r.headers["content-security-policy"]
    assert "unsafe-inline" not in admin.get("/ipmi/{}".format(sid)).headers["content-security-policy"]
    assert '/static/xterm/xterm.js' in r.text and admin.get("/static/xterm/xterm.js").status_code == 200

    r = start(admin, sid)
    # die Grösse folgt ab Werk dem Fenster; an einer Shell lässt sie sich dem Server mitteilen
    assert '<option value="fenster">passend zum Fenster</option><option value="80x24">' in r.text and 'id="konsole-stty"' in r.text
    assert "verbunden" in r.text and "geöffnet von Administrator" in r.text and 'class="mainnav"' not in r.text
    assert "Dieser BMC meldet: Konsole über das Netz eingeschaltet, 115.2 kbit/s" in admin.get(here(sid, "/anleitung")).text
    assert last_audit() == [("console_open", 1, "")]
    session = console.live(sid)
    assert session and 'sitzung={}"'.format(session.id) in r.text.replace("\n", "")
    assert wait(lambda: "beispiel login: " in session.text())
    assert start(admin, sid).status_code == 200 and console.live(sid) is session        # ein zweites «Verbinden» ändert nichts

    assert type_in(admin, sid, b"root\r").status_code == 204
    assert wait(lambda: "-sh: root: nicht gefunden" in session.text())
    # das Fluchtzeichen von ipmitool kommt nie durch – auch «~.» am Zeilenanfang ist gewöhnlicher Text
    assert type_in(admin, sid, b"\r~.\x1e.\x1e\r").status_code == 204
    assert wait(lambda: "-sh: ~..: nicht gefunden" in session.text()) and "FLUCHTZEICHEN" not in session.text() and not session.closed
    assert "-e \x1e sol activate" in remembered.read_text()
    # getippt wird nichts mitgeschrieben: im Protokoll steht nur das Öffnen
    assert last_audit() == [("console_open", 1, "")]

    assert admin.post(here(sid, "/eingabe"), content=b"x").status_code == 400                       # ohne Formular-Token
    assert type_in(admin, sid, b"x" * (console.INPUT_MAX + 1)).status_code == 413

    r = admin.post(here(sid), data={"csrf": admin.csrf, "action": "stop"}, follow_redirects=True)
    assert "Die Konsole ist getrennt" in r.text and "getrennt" in r.text and console.live(sid) is None
    assert last_audit() == [("console_close", 1, "")]
    assert type_in(admin, sid, b"x").status_code == 409
    # ipmitool kann dem BMC beim Beenden nichts mehr sagen – Maschinist gibt die Konsole danach selbst frei
    assert json.loads((remembered.parent / "zustand.json").read_text())["sol"] is False
    assert "Verbinden" in r.text and "Server Konsole" in r.text            # die letzte Ausgabe bleibt zu sehen
    r = start(admin, sid)
    assert console.live(sid) is not session and wait(lambda: "login" in console.live(sid).text())


def test_ereignisstrom(admin, clean):
    sid = server(admin, "Server Strom")
    start(admin, sid)
    session = console.live(sid)
    assert wait(lambda: "login: " in session.text())
    type_in(admin, sid, "grüezi\rexit\r".encode("utf-8"))
    assert wait(lambda: session.closed) and session.exit_code == 0

    url = here(sid, "/strom?sitzung=" + session.id)
    r = admin.get(url)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/event-stream") and "no-store" in r.headers["cache-control"]
    found = events(r.text)
    assert [e[0] for e in found] == ["neu", "daten", "ende"] and found[-1][2] == "beendet"
    text = base64.b64decode(found[1][2]).decode("utf-8")
    assert text == session.text() and "grüezi: nicht gefunden" in text and text.endswith("[SOL session closed by BMC]\r\n")
    total = found[1][1]
    assert total == len(session.text().encode("utf-8"))

    # nach einem Unterbruch nennt der Browser die letzte Stelle und bekommt nur den Rest
    r = admin.get(url, headers={"Last-Event-ID": str(total - 30)})
    found = events(r.text)
    assert [e[0] for e in found] == ["daten", "ende"] and len(base64.b64decode(found[0][2])) == 30
    assert [e[0] for e in events(admin.get(url, headers={"Last-Event-ID": str(total)}).text)] == ["ende"]
    assert [e[0] for e in events(admin.get(url, headers={"Last-Event-ID": str(total + 99)}).text)] == ["neu", "daten", "ende"]
    assert admin.get(here(sid, "/strom?sitzung=fremd")).status_code == 404
    # die Seite zeigt die beendete Konsole weiter an
    html = admin.get(here(sid)).text
    assert 'data-live="0"' in html and "Fremde Sitzung trennen und verbinden" in html


@pytest.fixture
def web():
    """Das Programm an einem echten Port: Nur so lässt sich ein Strom prüfen, der nie von selbst endet. Ohne Start
    und Ende des Programms (lifespan) – der Zeitgeber bleibt stehen."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    running = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="off"))
    thread = threading.Thread(target=running.run, daemon=True)
    thread.start()
    assert wait(lambda: running.started)
    yield port
    running.should_exit = True
    thread.join(10)


def test_laufende_uebertragung(admin, clean, web, monkeypatch):
    monkeypatch.setattr(routes_console, "PING", 0.2)
    sid = server(admin, "Server Live")
    start(admin, sid)
    session = console.live(sid)
    headers = {"Cookie": "maschinist_session=" + admin.cookies.get("maschinist_session")}
    stream = http.client.HTTPConnection("127.0.0.1", web, timeout=10)
    stream.request("GET", here(sid, "/strom?sitzung=" + session.id), headers=headers)
    answer = stream.getresponse()
    assert answer.status == 200 and "unsafe-inline" not in answer.headers["content-security-policy"]
    seen = {"text": "", "pings": 0}

    def read_until(check):
        deadline = time.time() + 10
        while not check() and time.time() < deadline:
            line = answer.readline().decode("ascii").rstrip("\n")
            if line.startswith("data: ") and len(line) > 6:
                seen["text"] += base64.b64decode(line[6:]).decode("utf-8", "replace")
            elif line.startswith(": da"):
                seen["pings"] += 1
        return check()

    assert read_until(lambda: "beispiel login: " in seen["text"]) and session.viewers == 1
    assert read_until(lambda: seen["pings"] >= 2)               # Lebenszeichen, solange nichts geschieht
    # tippen – über denselben Webserver – und die Antwort kommt im offenen Strom an
    typing = http.client.HTTPConnection("127.0.0.1", web, timeout=10)
    typing.request("POST", here(sid, "/eingabe"), body=b"farbe\r", headers=dict(headers, **{"X-CSRF-Token": admin.csrf}))
    assert typing.getresponse().status == 204
    assert read_until(lambda: "\x1b[41;97m rot " in seen["text"] and seen["text"].endswith("$ "))
    typing.close()
    # der Browser geht: Der Zuschauer verschwindet, die Konsole läuft weiter
    stream.close()
    assert wait(lambda: session.viewers == 0) and not session.closed and session.unwatched(time.time() + 5) >= 5


def test_zuschauer_und_puffer(admin, clean):
    sid = server(admin, "Server Puffer")
    start(admin, sid)
    session = console.live(sid)
    woke = []
    listener = lambda: woke.append(1)       # noqa: E731
    session.add_listener(listener)
    assert session.viewers == 1 and session.unwatched() == 0
    assert wait(lambda: "login: " in session.text())
    woke.clear()
    type_in(admin, sid, b"viel\r")          # weit mehr, als der Puffer hält
    assert wait(lambda: woke)               # neue Ausgabe weckt den Zuschauer
    assert wait(lambda: "Zeile 05999" in session.text(), 15)
    data, offset, fresh = session.read_from(0)
    assert fresh and len(data) == console.CHUNK and offset - len(data) > 100000       # der Anfang ist nicht mehr da
    seen = len(data)
    while True:
        data, offset, fresh = session.read_from(offset)
        assert not fresh
        if not data:
            break
        seen += len(data)
    assert console.BUFFER - 200 <= seen <= console.BUFFER
    session.remove_listener(listener)
    assert session.viewers == 0 and session.unwatched(time.time() + 50) >= 50


def test_aufraeumen(admin, clean, remembered):      # noqa: F811
    sid = server(admin, "Server Leer")
    start(admin, sid)
    session = console.live(sid)
    assert wait(lambda: "login" in session.text())
    assert console.sweep() == []                                            # eben geöffnet
    listener = lambda: None                 # noqa: E731
    session.add_listener(listener)
    assert console.sweep(time.time() + console.IDLE + 5) == []              # jemand sieht zu
    session.remove_listener(listener)
    assert console.sweep(time.time() + console.IDLE + 5) == [sid] and session.closed and session.stopped_by == "idle"
    assert console.get(sid) is session                                      # die letzte Ausgabe bleibt noch eine Weile
    assert console.sweep(time.time() + 2 * console.IDLE + 10) == [] and console.get(sid) is None
    # der Zeitgeber hält das Ende im Protokoll fest
    start(admin, sid)
    console.live(sid)._unwatched_since -= console.IDLE + 5
    console.tick()
    assert last_audit() == [("console_close", 1, "idle")] and console.live(sid) is None


def test_system_oder_zugang_weg(admin, clean):
    sid = server(admin, "Server Fort")
    start(admin, sid)
    session = console.live(sid)
    admin.post("/admin/systeme/{}".format(sid), data={"csrf": admin.csrf, "action": "access_delete", "kind": "bmc"})
    assert session.closed and console.get(sid) is None
    assert admin.get(here(sid)).status_code == 404
    other = server(admin, "Server Weg")
    start(admin, other)
    session = console.live(other)
    admin.post("/admin/systeme/{}".format(other), data={"csrf": admin.csrf, "action": "delete"})
    assert session.closed and console.get(other) is None


# --------------------------------------------------------------------------- #
# Wenn es nicht geht
# --------------------------------------------------------------------------- #

def test_anmeldung_abgelehnt_kostet_einen_versuch(admin, clean, remembered):      # noqa: F811
    sid = add_system(admin, "Server Falsch")
    add_bmc(admin, sid, secret="falsches Passwort")
    bmc.poll(sid)
    remembered.write_text("")
    r = start(admin, sid)
    assert "Die Konsole liess sich nicht öffnen. Der BMC lehnt das Passwort ab." in r.text and "RAKP 2 HMAC is invalid" in r.text
    assert console.get(sid) is None and "Die Konsole ist nicht verbunden" in r.text
    action, ok, detail = last_audit()[0]
    assert (action, ok) == ("console_open", 0) and "HMAC" in detail
    # ein BMC sperrt ein Konto nach wenigen Fehlversuchen: Es war genau ein Aufruf
    calls = remembered.read_text().splitlines()
    assert len(calls) == 1 and calls[0].endswith("-v sol info")

    down = add_system(admin, "Server Stumm")
    add_bmc(admin, down, address="192.0.2.99")
    assert "Unter dieser Adresse antwortet kein BMC" in start(admin, down).text


def test_ausgeschaltet_und_belegt(admin, clean, remembered, monkeypatch):      # noqa: F811
    sid = server(admin, "Server Belegt")
    monkeypatch.setenv("FAKE_IPMI_SOL", "off")
    r = start(admin, sid)
    assert "Serial over LAN) ist am BMC ausgeschaltet" in r.text and console.get(sid) is None
    assert "Konsole über das Netz ausgeschaltet" in admin.get(here(sid, "/anleitung")).text      # auch in der Anleitung
    monkeypatch.delenv("FAKE_IPMI_SOL")
    # am BMC ist noch eine Sitzung offen (etwa aus dessen Weboberfläche): ipmitool sagt es und endet
    (remembered.parent / "zustand.json").write_text(json.dumps({"sol": True}))
    r = start(admin, sid)
    session = console.get(sid)
    assert wait(lambda: session.closed) and "SOL payload already active on another session" in session.text() and session.exit_code == 1
    assert "Fremde Sitzung trennen und verbinden" in admin.get(here(sid)).text
    r = start(admin, sid, action="force")
    session = console.live(sid)
    assert session and wait(lambda: "login: " in session.text())
    assert "sol deactivate" in remembered.read_text()


def test_zugang_ueber_redfish_nimmt_den_port_von_ipmi(admin, clean, remembered):      # noqa: F811
    sid = add_system(admin, "Server Rot")
    add_bmc(admin, sid, protocol="redfish", port="443")
    with db.get() as conn:
        access, _ = console._access(conn, sid)
    assert access["port"] == 623
    with db.get() as conn:      # ohne Abfrage über Redfish: die Seite braucht nur den Zugang
        conn.execute("INSERT INTO bmc_state (system_id, ok) VALUES (?, 1)", (sid,))
    r = start(admin, sid)
    assert console.live(sid) and "-p 623 " in remembered.read_text() and "-p 443" not in remembered.read_text()


def test_smc_rakp_wird_beim_verbinden_neu_geprueft(admin, clean, device, remembered):      # noqa: F811
    """Ist «SMC RAKP» eingeschaltet, lehnt der BMC jede Anmeldung über IPMI ab. Maschinist versucht es dann gar nicht
    erst – sieht aber beim Verbinden über Redfish nach, ob es inzwischen ausgeschaltet ist."""
    sid = add_system(admin, "Server Rakp")
    add_bmc(admin, sid, address="127.0.0.1", port=str(device.port), protocol="redfish")
    device.rakp = "Enabled"
    assert bmc.poll(sid, force=True) is True
    html = admin.get(here(sid)).text
    assert "Am BMC ist «SMC RAKP» eingeschaltet" in html and re.search(r'<button class="btn sm primary">Verbinden', html)
    remembered.write_text("")
    r = start(admin, sid)
    assert "Am BMC ist «SMC RAKP» eingeschaltet" in r.text and console.get(sid) is None
    assert remembered.read_text() == ""                                    # kein Versuch über IPMI
    assert last_audit() == [("console_open", 0, "SMC RAKP")]
    # am BMC ausgeschaltet – ohne dass jemand «Jetzt abfragen» drückt
    device.rakp = "Disabled"
    r = start(admin, sid)
    assert console.live(sid) and "verbunden" in r.text and "Am BMC ist «SMC RAKP» eingeschaltet" not in r.text
    assert last_audit() == [("console_open", 1, "")]


def test_rechte(admin, clean, make_user):
    sid = server(admin, "Server Recht")
    start(admin, sid)
    session = console.live(sid)
    assert wait(lambda: "login" in session.text())
    reader = make_user("zuschauerin", {"ipmi": 1})
    assert reader.get(here(sid)).status_code == 403
    assert reader.get(here(sid, "/strom?sitzung=" + session.id)).status_code == 403
    assert type_in(reader, sid, b"reboot\r").status_code == 403
    assert reader.post(here(sid), data={"csrf": reader.csrf, "action": "stop"}).status_code == 403
    assert not session.closed and "reboot" not in session.text()
    html = reader.get("/ipmi/{}".format(sid)).text          # kein Knopf zur Konsole, aber der Absprung zum BMC
    assert "/konsole" not in html and 'href="https://192.0.2.7/"' in html
    writer = make_user("schreiberin", {"ipmi": 2})
    assert 'href="/ipmi/{}/konsole" target="_blank"'.format(sid) in writer.get("/ipmi/{}".format(sid)).text      # in einem neuen Fenster
    html = writer.get(here(sid)).text                       # dieselbe Konsole für alle mit Schreibrecht
    assert "geöffnet von Administrator" in html and session.id in html
    assert type_in(writer, sid, b"hallo\r").status_code == 204 and wait(lambda: "hallo: nicht gefunden" in session.text())
    assert admin.get("/ipmi/9999/konsole").status_code == 404
    assert reader.get(here(sid, "/anleitung")).status_code == 403 and writer.get(here(sid, "/anleitung")).status_code == 200


def test_auskunft_des_bmc_lesen():
    found = console.parse_info("Info: SOL parameter 'Payload Channel (7)' not supported - defaulting to 0x01\n"
                               "Set in progress                 : set-complete\nEnabled                         : true\n"
                               "Privilege Level                 : ADMINISTRATOR\nVolatile Bit Rate (kbps)        : 57.6\n"
                               "Non-Volatile Bit Rate (kbps)    : 115.2\n")
    assert found == {"enabled": True, "rate": "115.2", "privilege": "ADMINISTRATOR"}
    assert console.parse_info("Enabled : false\nNon-Volatile Bit Rate (kbps) : IPMI-Over-Serial-Setting\n") == {
        "enabled": False, "rate": "", "privilege": ""}
