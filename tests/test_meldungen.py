"""Etappe E4: Watchdog und Benachrichtigungen – gegen nachgestellte Dienste (tests/fake_dienste.py) und ein
nachgestelltes ipmitool. Kein Test sendet an einen echten Mailserver oder einen echten Gotify-Server."""
import re
import socket
from datetime import datetime, timedelta

import pytest

from app import bmc, db, notify, reach, watch

from .fake_dienste import FakeGotify, FakeSmtp
from .test_ipmi import server
from .test_systeme import add_system

URL = "/admin/meldungen"
MAIL_PASSWORD = "Post-Geheim 7!"


@pytest.fixture
def smtp():
    fake = FakeSmtp()
    yield fake
    fake.close()


@pytest.fixture
def gotify():
    fake = FakeGotify()
    yield fake
    fake.close()


def add_channel(admin, kind, name, **fields):
    data = dict({"csrf": admin.csrf, "action": "save", "kind": kind, "name": name, "enabled": "1"}, **fields)
    r = admin.post(URL + "/kanal/neu", data=data, follow_redirects=False)
    assert r.status_code == 303, re.findall(r'role="alert">([^<]+)', r.text)
    return int(r.headers["location"].rsplit("/", 1)[1])


def email_channel(admin, smtp, name="Postfach", **more):
    fields = {"host": "127.0.0.1", "port": str(smtp.port), "security": "none", "sender": "maschinist@beispiel.ch",
              "recipients": "anna@beispiel.ch, betrieb@beispiel.ch"}
    return add_channel(admin, "email", name, **dict(fields, **more))


def gotify_channel(admin, gotify, name="Handy", secret=FakeGotify.TOKEN, **more):
    return add_channel(admin, "gotify", name, url=gotify.url, secret=secret, verify="1", **more)


def rows(sql, args=()):
    with db.get() as conn:
        return db.all_(conn, sql, args)


def open_incidents():
    return [(r["system_name"], r["kind"], r["key"], r["severity"], r["silent"]) for r in
            rows("SELECT * FROM incidents WHERE closed_at IS NULL ORDER BY id")]


def polls(system_id, count):
    for _ in range(count):
        bmc.poll(system_id, force=True)


# --------------------------------------------------------------------------- #
# Vom Zustand zur Störung zur Meldung
# --------------------------------------------------------------------------- #

def test_ausfall_des_bmc_wird_gemeldet_und_das_ende_auch(admin, clean, smtp, gotify, monkeypatch):
    email_channel(admin, smtp)
    gotify_channel(admin, gotify)
    sid = server(admin, "Server Nord")
    polls(sid, 1)
    assert open_incidents() == [] and "Keine offenen Störungen" in admin.get("/stoerungen").text

    monkeypatch.setenv("FAKE_IPMI_DOWN", "1")
    polls(sid, 2)                                    # zwei verlorene Antworten sind noch keine Störung
    assert open_incidents() == [] and rows("SELECT * FROM notify_outbox") == []
    polls(sid, 1)                                    # die dritte in Folge ist eine
    assert open_incidents() == [("Server Nord", "bmc_down", "", "critical", 0)]
    polls(sid, 4)                                    # sie bleibt eine Störung – und eine Meldung je Kanal
    assert len(open_incidents()) == 1 and len(rows("SELECT * FROM notify_outbox")) == 2
    assert notify.flush() == (2, 0) and notify.flush() == (0, 0)

    mail = smtp.messages[0]
    assert mail["to"] == ["anna@beispiel.ch", "betrieb@beispiel.ch"] and mail["from"] == "maschinist@beispiel.ch"
    assert mail["subject"] == "[Maschinist] Störung: Server Nord – BMC antwortet nicht"
    assert "System: Server Nord" in mail["text"] and "Schwere: kritisch" in mail["text"] and "Seit: " in mail["text"]
    assert "/stoerungen" not in mail["text"]         # ohne eingetragene Adresse kein Link
    push = gotify.messages[0]
    assert push["title"] == mail["subject"] and push["priority"] == 8 and "Regel: BMC antwortet nicht" in push["message"]

    html = admin.get("/stoerungen").text
    assert "Server Nord" in html and "BMC antwortet nicht" in html and 'class="count">1<' in html
    start = admin.get("/").text                 # die Übersicht nennt die Zahl und zeigt die Störung selbst
    assert '<b>1</b><span>offene Störungen</span>' in start and "Alle ansehen (1)" in start and "BMC antwortet nicht" in start

    monkeypatch.delenv("FAKE_IPMI_DOWN")
    polls(sid, 1)                                    # eine gute Antwort beendet sie noch nicht
    assert len(open_incidents()) == 1
    polls(sid, 1)
    assert open_incidents() == [] and notify.flush() == (2, 0)
    assert smtp.messages[1]["subject"] == "[Maschinist] Behoben: Server Nord – BMC antwortet nicht" and "Bis: " in smtp.messages[1]["text"]
    assert gotify.messages[1]["priority"] == 2       # das Ende lässt das Telefon nicht klingeln
    html = admin.get("/stoerungen").text
    assert "Keine offenen Störungen" in html and "Beendete Störungen" in html and 'class="count"' not in html
    assert [r["last_error"] for r in rows("SELECT last_error, last_ok FROM notify_channels")] == ["", ""]


def test_kritischer_zustand_und_link(admin, clean, gotify, monkeypatch):
    gotify_channel(admin, gotify)
    r = admin.post(URL, data={"csrf": admin.csrf, "action": "settings", "repeat_hours": "0", "base_url": "https://maschinist.beispiel.lan/"},
                   follow_redirects=True)
    assert "Ruhezeit und Wiederholung sind gespeichert" in r.text
    sid = server(admin, "Server Keller")
    monkeypatch.setenv("FAKE_IPMI_HOT", "1")
    polls(sid, 1)
    assert open_incidents() == []
    polls(sid, 1)                                    # «kritisch» zählt nach zwei Messungen
    assert open_incidents() == [("Server Keller", "health_critical", "", "critical", 0)]
    notify.flush()
    assert gotify.messages[0]["message"].endswith("https://maschinist.beispiel.lan/stoerungen")
    assert "Einzelheiten: " in gotify.messages[0]["message"]            # welcher Sensor es ist
    monkeypatch.setenv("FAKE_IPMI_OFF", "1")         # «ausgeschaltet» ist ab Werk keine Störung
    monkeypatch.delenv("FAKE_IPMI_HOT")
    polls(sid, 3)
    assert open_incidents() == []


def test_wartung_schweigt(admin, clean, gotify, monkeypatch):
    gotify_channel(admin, gotify)
    sid = server(admin, "Server West")
    until = (datetime.now() + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M")
    r = admin.post("/admin/systeme/{}".format(sid), data={"csrf": admin.csrf, "action": "save", "name": "Server West", "address": "192.0.2.40",
                                                         "watch_form": "1", "maintenance_until": until}, follow_redirects=True)
    assert r.status_code == 200 and 'value="{}"'.format(until) in admin.get("/admin/systeme/{}".format(sid)).text
    monkeypatch.setenv("FAKE_IPMI_DOWN", "1")
    polls(sid, 3)
    assert open_incidents() == [("Server West", "bmc_down", "", "critical", 1)]      # zu sehen, aber still
    assert rows("SELECT * FROM notify_outbox") == []
    assert "während einer Wartung entstanden" in admin.get("/stoerungen").text
    monkeypatch.delenv("FAKE_IPMI_DOWN")
    polls(sid, 2)
    assert open_incidents() == [] and rows("SELECT * FROM notify_outbox") == [] and gotify.messages == []
    # ein unsinniger Zeitpunkt wird abgewiesen, ein vergangener gilt nicht mehr
    r = admin.post("/admin/systeme/{}".format(sid), data={"csrf": admin.csrf, "action": "save", "name": "Server West", "watch_form": "1",
                                                         "maintenance_until": "morgen"})
    assert r.status_code == 400 and "kein gültiger Zeitpunkt" in r.text
    with db.get() as conn:
        conn.execute("UPDATE systems SET maintenance_until=datetime('now', '-1 minute') WHERE id=?", (sid,))
        assert not watch.in_maintenance(conn, sid)


def test_regeln_aendern(admin, clean, gotify, monkeypatch):
    gotify_channel(admin, gotify)
    sid = server(admin, "Server Ost")
    form = {"csrf": admin.csrf, "action": "rules"}
    for kind, spec in watch.KINDS.items():
        form.update({"enabled_" + kind: "1" if spec["enabled"] else "", "after_" + kind: str(spec["after"]), "severity_" + kind: spec["severity"]})
    form.update({"enabled_bmc_down": "", "enabled_power_off": "1", "after_power_off": "999", "severity_power_off": "unsinn"})
    assert "Die Regeln sind gespeichert" in admin.post(URL, data=form, follow_redirects=True).text
    with db.get() as conn:
        found = watch.rules(conn)
    assert not found["bmc_down"]["enabled"] and found["power_off"] == dict(watch.KINDS["power_off"], enabled=True, after=30)
    assert rows("SELECT action FROM audit ORDER BY id DESC LIMIT 1")[0]["action"] == "watch_rules"
    monkeypatch.setenv("FAKE_IPMI_DOWN", "1")
    polls(sid, 4)
    assert open_incidents() == []                   # die Regel ist aus
    # wird eine Regel ausgeschaltet, endet ihre offene Störung mit der nächsten guten Messung
    with db.get() as conn:
        conn.execute("UPDATE watch_rules SET enabled=1, after=1 WHERE kind='bmc_down'")
    polls(sid, 1)
    assert len(open_incidents()) == 1
    with db.get() as conn:
        conn.execute("UPDATE watch_rules SET enabled=0 WHERE kind='bmc_down'")
    monkeypatch.delenv("FAKE_IPMI_DOWN")
    polls(sid, 1)
    assert open_incidents() == []


def test_zugang_entfernt_beendet_die_stoerung_still(admin, clean, gotify, monkeypatch):
    gotify_channel(admin, gotify)
    sid = server(admin, "Server Alt")
    monkeypatch.setenv("FAKE_IPMI_DOWN", "1")
    polls(sid, 3)
    notify.flush()
    assert len(open_incidents()) == 1 and len(gotify.messages) == 1
    admin.post("/admin/systeme/{}".format(sid), data={"csrf": admin.csrf, "action": "access_delete", "kind": "bmc"})
    assert open_incidents() == [] and notify.flush() == (0, 0)
    # die Störung bleibt in der Liste, auch wenn das System gelöscht ist
    admin.post("/admin/systeme/{}".format(sid), data={"csrf": admin.csrf, "action": "delete"})
    assert "Server Alt" in admin.get("/stoerungen").text


# --------------------------------------------------------------------------- #
# Ruhezeit, nur Kritisches, Wiederholung
# --------------------------------------------------------------------------- #

def test_ruhezeit(admin, clean, gotify):
    def settings(**fields):
        return admin.post(URL, data=dict({"csrf": admin.csrf, "action": "settings", "repeat_hours": "0"}, **fields), follow_redirects=True).text

    assert "Ruhezeit ist eine Stunde von 0 bis 23" in settings(quiet_from="24", quiet_to="6")
    assert "Beginn und Ende" in settings(quiet_from="22")
    assert "0 bis 168" in settings(repeat_hours="200")
    assert "beginnt mit http" in settings(base_url="maschinist.beispiel.lan")
    assert "sind gespeichert" in settings(quiet_from="22", quiet_to="6")
    at = lambda hour: datetime(2026, 12, 14, hour, 30)      # noqa: E731
    with db.get() as conn:
        assert [notify.quiet(conn, at(h)) for h in (21, 22, 23, 0, 5, 6, 12)] == [False, True, True, True, True, False, False]
    settings(quiet_from="8", quiet_to="17")
    with db.get() as conn:
        assert [notify.quiet(conn, at(h)) for h in (7, 8, 16, 17)] == [False, True, True, False]

    gotify_channel(admin, gotify)
    sid = add_system(admin, "Server Nacht")
    hour = datetime.now().hour
    assert "gerade Ruhezeit" in settings(quiet_from=str(hour), quiet_to=str((hour + 1) % 24))
    with db.get() as conn:
        assert watch.observe(conn, sid, "bmc_denied", True, "Passwort abgelehnt")[0] == "opened"      # Warnung: bleibt in der Ruhezeit liegen
        assert conn.execute("SELECT COUNT(*) FROM notify_outbox").fetchone()[0] == 0
        for _ in range(3):
            watch.observe(conn, sid, "bmc_down", True)                                                 # Kritisches geht immer hinaus
        assert conn.execute("SELECT COUNT(*) FROM notify_outbox").fetchone()[0] == 1
    notify.flush()
    assert [m["priority"] for m in gotify.messages] == [8]
    assert "sind gespeichert" in settings()         # beide Felder leer: keine Ruhezeit
    with db.get() as conn:
        assert not notify.quiet(conn)


def test_kanal_nur_fuer_kritisches_und_ausgeschaltet(admin, clean, gotify, smtp):
    gotify_channel(admin, gotify, only_critical="1")
    email_channel(admin, smtp)
    off = email_channel(admin, smtp, name="Aus")
    r = admin.post("{}/kanal/{}".format(URL, off), data={"csrf": admin.csrf, "action": "save", "name": "Aus", "host": "127.0.0.1",
                                                         "port": str(smtp.port), "security": "none", "sender": "maschinist@beispiel.ch",
                                                         "recipients": "carla@beispiel.ch"}, follow_redirects=True)      # ohne «eingeschaltet»
    assert "ausgeschaltet" in admin.get(URL).text and r.status_code == 200
    sid = add_system(admin, "Server Leise")
    with db.get() as conn:
        watch.observe(conn, sid, "bmc_denied", True)
    assert notify.flush() == (1, 0)
    assert len(smtp.messages) == 1 and smtp.messages[0]["to"] == ["anna@beispiel.ch", "betrieb@beispiel.ch"] and gotify.messages == []
    assert "Schwere: Warnung" in smtp.messages[0]["text"]


def test_wiederholung(admin, clean, gotify):
    gotify_channel(admin, gotify)
    admin.post(URL, data={"csrf": admin.csrf, "action": "settings", "repeat_hours": "4"})
    sid, quiet_one = add_system(admin, "Server Lang"), add_system(admin, "Server Pause")
    with db.get() as conn:
        for _ in range(3):
            watch.observe(conn, sid, "bmc_down", True)
            watch.observe(conn, quiet_one, "bmc_down", True)
        watch.observe(conn, sid, "bmc_denied", True)                     # Warnungen werden nicht wiederholt
    assert notify.flush() == (3, 0)
    with db.get() as conn:
        assert notify.repeat_due(conn) == 0                              # noch keine vier Stunden her
        conn.execute("UPDATE incidents SET notified_at=datetime('now', '-5 hours')")
        conn.execute("UPDATE systems SET maintenance_until=datetime('now', '+1 hour') WHERE id=?", (quiet_one,))
        assert notify.repeat_due(conn) == 1                              # nur die kritische, nicht die in Wartung
        assert notify.repeat_due(conn) == 0
    notify.flush()
    assert gotify.messages[-1]["title"] == "[Maschinist] Dauert an: Server Lang – BMC antwortet nicht"


# --------------------------------------------------------------------------- #
# Kanäle
# --------------------------------------------------------------------------- #

def test_gotify_kanal_pruefen(admin, clean, gotify):
    assert "Noch kein Kanal" in admin.get(URL).text
    r = admin.post(URL + "/kanal/neu", data={"csrf": admin.csrf, "action": "save", "kind": "gotify", "name": "Handy", "url": gotify.url})
    assert r.status_code == 400 and "braucht den Schlüssel der Anwendung" in r.text
    r = admin.post(URL + "/kanal/neu", data={"csrf": admin.csrf, "action": "save", "kind": "gotify", "name": "Handy", "url": "gotify.beispiel.lan",
                                             "secret": "x"})
    assert r.status_code == 400 and "beginnt mit http" in r.text and 'value="gotify.beispiel.lan"' in r.text
    cid = gotify_channel(admin, gotify, secret="falscher-Schluessel")
    here = "{}/kanal/{}".format(URL, cid)
    # der Schlüssel liegt verschlüsselt in der Datenbank und steht auf keiner Seite
    stored = rows("SELECT secret FROM notify_channels WHERE id=?", (cid,))[0]["secret"]
    assert stored and "falscher-Schluessel" not in stored
    assert "falscher-Schluessel" not in admin.get(here).text + admin.get(URL).text

    r = admin.post(here, data={"csrf": admin.csrf, "action": "test"}, follow_redirects=True)
    assert "Die Probe-Meldung ging nicht hinaus: HTTP 401: Unauthorized" in r.text and gotify.messages == []
    assert "Letzter Versuch gescheitert: HTTP 401" in r.text
    last = rows("SELECT action, ok, detail FROM audit ORDER BY id DESC LIMIT 1")[0]
    assert (last["action"], last["ok"]) == ("channel_test", 0) and last["detail"].startswith("Handy: HTTP 401")

    # neuer Schlüssel; ein leeres Feld lässt den gespeicherten stehen
    form = {"csrf": admin.csrf, "action": "save", "name": "Handy", "url": gotify.url + "/", "verify": "1", "enabled": "1"}
    admin.post(here, data=dict(form, secret=FakeGotify.TOKEN))
    admin.post(here, data=form)
    r = admin.post(here, data={"csrf": admin.csrf, "action": "test"}, follow_redirects=True)
    assert "Die Probe-Meldung ist hinausgegangen" in r.text and "Zuletzt gelungen" in r.text
    assert gotify.messages == [{"title": "[Maschinist] Probe-Meldung", "priority": 5,
                                "message": "Diese Meldung prüft den Kanal. Kommt sie an, erreichen dich auch Störungen auf diesem Weg."}]

    # der Server ist gar nicht da
    port = free_port()
    admin.post(here, data=dict(form, url="http://127.0.0.1:{}".format(port)))
    r = admin.post(here, data={"csrf": admin.csrf, "action": "test"}, follow_redirects=True)
    assert "Die Probe-Meldung ging nicht hinaus" in r.text and "refused" in r.text.lower()

    r = admin.post(here, data={"csrf": admin.csrf, "action": "delete"}, follow_redirects=True)
    assert "Der Kanal «Handy» ist gelöscht" in r.text and admin.get(here).status_code == 404


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_email_kanal_mit_anmeldung(admin, clean):
    fake = FakeSmtp(user="maschinist", password=MAIL_PASSWORD)
    try:
        for bad, text in (({"host": "mail server"}, "Mailservers ist ungültig"), ({"sender": "ohne-at"}, "E-Mail-Adressen"),
                          ({"recipients": ""}, "E-Mail-Adressen"), ({"port": "70000"}, "1 bis 65535"), ({"name": ""}, "braucht einen Namen")):
            data = {"csrf": admin.csrf, "action": "save", "kind": "email", "name": "Postfach", "host": "127.0.0.1", "port": str(fake.port),
                    "security": "none", "sender": "maschinist@beispiel.ch", "recipients": "anna@beispiel.ch"}
            r = admin.post(URL + "/kanal/neu", data=dict(data, **bad))
            assert r.status_code == 400 and text in r.text, bad
        cid = email_channel(admin, fake, username="maschinist", secret="falsch", recipients="anna@beispiel.ch")
        here = "{}/kanal/{}".format(URL, cid)
        r = admin.post(here, data={"csrf": admin.csrf, "action": "test"}, follow_redirects=True)
        assert "ging nicht hinaus" in r.text and "535" in r.text and fake.messages == []
        admin.post(here, data={"csrf": admin.csrf, "action": "save", "name": "Postfach", "host": "127.0.0.1", "port": str(fake.port), "security": "none",
                               "username": "maschinist", "secret": MAIL_PASSWORD, "sender": "maschinist@beispiel.ch",
                               "recipients": "anna@beispiel.ch", "enabled": "1"})
        assert MAIL_PASSWORD not in admin.get(here).text and MAIL_PASSWORD not in rows("SELECT secret FROM notify_channels")[0]["secret"]
        r = admin.post(here, data={"csrf": admin.csrf, "action": "test"}, follow_redirects=True)
        assert "ist hinausgegangen" in r.text
        assert fake.messages[0]["subject"] == "[Maschinist] Probe-Meldung" and fake.messages[0]["to"] == ["anna@beispiel.ch"]
        assert "Kommt sie an" in fake.messages[0]["text"]
    finally:
        fake.close()


def test_ausgang_versucht_es_wieder(admin, clean, gotify, smtp):
    gotify_channel(admin, gotify)
    email_channel(admin, smtp)
    sid = add_system(admin, "Server Zäh")
    gotify.broken, smtp.refuse = True, True
    with db.get() as conn:
        for _ in range(3):
            watch.observe(conn, sid, "bmc_down", True)
    assert notify.flush() == (0, 2)
    waiting = rows("SELECT tries, error, sent_at, next_try > datetime('now') AS later FROM notify_outbox ORDER BY id")
    assert [(w["tries"], w["sent_at"], w["later"]) for w in waiting] == [(1, None, 1), (1, None, 1)]
    assert "HTTP 500: Internal Server Error" in waiting[0]["error"] + waiting[1]["error"] and "451" in waiting[0]["error"] + waiting[1]["error"]
    assert notify.flush() == (0, 0)                  # der nächste Versuch ist noch nicht fällig
    html = admin.get(URL).text
    assert "nicht gesendete Meldungen" in html and "wartet, 1 Versuche" in html and "1 Meldungen warten" in html
    gotify.broken, smtp.refuse = False, False
    with db.get() as conn:
        conn.execute("UPDATE notify_outbox SET next_try=datetime('now', '-1 second')")
    assert notify.flush() == (2, 0) and len(gotify.messages) == 1 and len(smtp.messages) == 1
    assert "nicht gesendete Meldungen" not in admin.get(URL).text
    # nach sechs Fehlversuchen gibt Maschinist eine Meldung auf, statt sie ewig zu versuchen
    gotify.broken = True
    with db.get() as conn:
        watch.observe(conn, sid, "bmc_denied", True)
    for _ in range(notify.MAX_TRIES + 1):
        notify.flush()
        with db.get() as conn:
            conn.execute("UPDATE notify_outbox SET next_try=datetime('now', '-1 second') WHERE sent_at IS NULL")
    stuck = rows("SELECT tries FROM notify_outbox WHERE sent_at IS NULL")
    assert [s["tries"] for s in stuck] == [notify.MAX_TRIES] and "aufgegeben" in admin.get(URL).text


# --------------------------------------------------------------------------- #
# Erreichbarkeit
# --------------------------------------------------------------------------- #

def test_ports_lesen():
    assert reach.clean_ports(" 22, 443;8080 22 ") == "22,443,8080" and reach.clean_ports("") == ""
    for bad in ("ssh", "0", "70000", "22-25", "1,2,3,4,5,6,7,8,9"):
        with pytest.raises(ValueError):
            reach.clean_ports(bad)


def test_erreichbarkeit(admin, clean, gotify, monkeypatch):
    gotify_channel(admin, gotify)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(128)         # niemand nimmt die Verbindungen ab: die Warteschlange muss für alle Prüfungen reichen
    open_port, closed_port = listener.getsockname()[1], free_port()
    try:
        r = admin.post("/admin/systeme/neu", data={"csrf": admin.csrf, "action": "save", "name": "Dienst", "address": "127.0.0.1",
                                                  "watch_form": "1", "watch_ports": "ssh"})
        assert r.status_code == 400 and "Ports sind Zahlen" in r.text and 'value="ssh"' in r.text
        assert rows("SELECT * FROM systems") == []          # abgewiesen heisst: nichts angelegt
        sid = add_system(admin, "Dienst", "127.0.0.1", watch_form="1", watch_ping="1", watch_ports="{}, {}".format(open_port, closed_port))
        add_system(admin, "Unbeobachtet", "127.0.0.1")
        answers = {"ping": True}
        monkeypatch.setattr(reach, "ping", lambda address: answers["ping"])
        with db.get() as conn:
            assert reach.targets(conn) == [sid]
        assert reach.poll_all() == [sid]             # der Zeitgeber steht: die Prüfung läuft gleich hier
        assert reach.poll(sid) == {"ping": True, "ports": {open_port: True, closed_port: False}}
        assert open_incidents() == []
        reach.poll(sid)                              # dritte Messung
        assert open_incidents() == [("Dienst", "port_down", str(closed_port), "critical", 0)]
        html = admin.get("/stoerungen").text
        assert "Port nicht erreichbar {}".format(closed_port) in html and "Erreichbarkeit" in html and "{} erreichbar".format(open_port) in html
        answers["ping"] = False
        for _ in range(3):
            reach.poll(sid)
        assert [i[1] for i in open_incidents()] == ["port_down", "ping_down"]
        notify.flush()
        assert sorted(m["title"] for m in gotify.messages) == ["[Maschinist] Störung: Dienst – Keine Antwort auf Ping",
                                                               "[Maschinist] Störung: Dienst – Port nicht erreichbar {}".format(closed_port)]
        # der Port wird nicht mehr geprüft: seine Störung endet still; Ping antwortet wieder
        admin.post("/admin/systeme/{}".format(sid), data={"csrf": admin.csrf, "action": "save", "name": "Dienst", "address": "127.0.0.1",
                                                         "watch_form": "1", "watch_ping": "1", "watch_ports": str(open_port)})
        answers["ping"] = True
        reach.poll(sid)
        assert [i[1] for i in open_incidents()] == ["ping_down"]
        reach.poll(sid)
        assert open_incidents() == []
        notify.flush()
        assert gotify.messages[-1]["title"] == "[Maschinist] Behoben: Dienst – Keine Antwort auf Ping" and len(gotify.messages) == 3
        # nichts mehr zu prüfen: der Stand verschwindet
        admin.post("/admin/systeme/{}".format(sid), data={"csrf": admin.csrf, "action": "save", "name": "Dienst", "address": "127.0.0.1", "watch_form": "1"})
        assert reach.poll_all() == [] and rows("SELECT * FROM reach_state") == []
    finally:
        listener.close()


def test_echter_ping_auf_den_eigenen_rechner():
    assert reach.tcp("127.0.0.1", free_port()) is False
    assert reach.ping("127.0.0.1") in (True, False)          # in manchen Umgebungen ist Ping nicht erlaubt; abstürzen darf es nie


# --------------------------------------------------------------------------- #
# Rechte
# --------------------------------------------------------------------------- #

def test_rechte(admin, clean, make_user, gotify):
    cid = gotify_channel(admin, gotify)
    sid = add_system(admin, "Server Sicht", "192.0.2.50")
    with db.get() as conn:
        for _ in range(3):
            watch.observe(conn, sid, "bmc_down", True)
            watch.observe(conn, sid, "ping_down", True)
    reader = make_user("leserin", {"ipmi": 1})
    nobody = make_user("ohnesicht", {})
    for client in (reader, nobody):
        assert client.get(URL).status_code == 403 and client.get("{}/kanal/{}".format(URL, cid)).status_code == 403
        assert client.post(URL, data={"csrf": client.csrf, "action": "rules"}).status_code == 403
        assert client.post("{}/kanal/{}".format(URL, cid), data={"csrf": client.csrf, "action": "test"}).status_code == 403
    assert gotify.messages == []
    html = reader.get("/stoerungen").text            # nur was zum Modul gehört, das sie lesen darf
    assert "BMC antwortet nicht" in html and "Keine Antwort auf Ping" not in html and 'class="count">1<' in html
    assert "/admin/meldungen" not in html
    html = nobody.get("/stoerungen").text
    assert "Keine offenen Störungen" in html and "Server Sicht" not in html and 'class="count"' not in html
    html = admin.get("/stoerungen").text
    assert "Keine Antwort auf Ping" in html and 'class="count">2<' in html
    assert admin.post(URL, data={"csrf": "falsch", "action": "rules"}).status_code == 400
