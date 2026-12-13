"""Etappe E10, Teil 1: Störungen aus den Werten der Linux-Server, einstellbare Schwellen, Lebenszeichen.
Gegen das nachgestellte ssh; das Lebenszeichen geht an einen Empfänger auf diesem Rechner."""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from app import db, hosts, nas, watch

from .test_hosts import page, server, state      # noqa: F401
from .test_meldungen import gotify, gotify_channel      # noqa: F401 (gotify ist eine Fixture)

URL = "/admin/meldungen"


def incidents(sid):
    with db.get() as conn:
        return [(r["kind"], r["detail"], r["closed_at"] is None) for r in
                db.all_(conn, "SELECT kind, detail, closed_at FROM incidents WHERE system_id=? ORDER BY id", (sid,))]


def polls(sid, count):
    for _ in range(count):
        hosts.poll(sid, force=True)


def rule(admin, **changes):
    """Speichert die Regeln, wie sie gelten – mit den genannten Änderungen (enabled_<Regel>, after_<Regel>)."""
    with db.get() as conn:
        rules = watch.rules(conn)
    data = {"csrf": admin.csrf, "action": "rules"}
    for kind, spec in rules.items():
        if spec["enabled"]:
            data["enabled_" + kind] = "1"
        data["after_" + kind], data["severity_" + kind] = str(spec["after"]), spec["severity"]
    for key, value in changes.items():
        if value is None:
            data.pop(key, None)
        else:
            data[key] = value
    assert admin.post(URL, data=data, follow_redirects=False).status_code == 303


def test_regeln_fuer_server(admin, clean, monkeypatch, gotify):      # noqa: F811
    sid = server(admin)
    gotify_channel(admin, gotify)
    polls(sid, 3)
    assert state(sid)["level"] == "ok" and incidents(sid) == [] and gotify.messages == []
    # eine fast volle Platte: kritisch, nach zwei Messungen eine Störung und eine Meldung
    monkeypatch.setenv("FAKE_SSH_FULL", "1")
    polls(sid, 1)
    assert state(sid)["level"] == "critical" and incidents(sid) == []
    polls(sid, 1)
    assert incidents(sid) == [("host_critical", "/srv 98 %", True)]
    from app import notify
    notify.flush()
    assert len(gotify.messages) == 1 and "Server in kritischem Zustand" in gotify.messages[0]["title"] and gotify.messages[0]["priority"] == 8
    assert "/srv 98 %" in gotify.messages[0]["message"]
    assert "Server in kritischem Zustand" in admin.get("/stoerungen").text
    monkeypatch.delenv("FAKE_SSH_FULL")
    polls(sid, 2)
    assert incidents(sid) == [("host_critical", "/srv 98 %", False)]
    # ein fehlgeschlagener Dienst: auffällig, nach drei Messungen. Dass ein Neustart aussteht, meldet ab Werk niemand.
    monkeypatch.setenv("FAKE_SSH_FAILED", "1")
    polls(sid, 3)
    assert state(sid)["data"]["os"]["reboot"] is True
    assert incidents(sid)[1:] == [("host_warning", "muster-dienst.service", True)]
    rule(admin, enabled_host_reboot="1", enabled_host_security="1")
    polls(sid, 1)
    kinds = [i[0] for i in incidents(sid) if i[2]]
    assert kinds == ["host_warning", "host_reboot", "host_security"] and incidents(sid)[-1][1] == "2"       # zwei Sicherheitsupdates
    # eine ausgeschaltete Regel beendet ihre Störung
    rule(admin, enabled_host_reboot=None, enabled_host_security=None)
    monkeypatch.delenv("FAKE_SSH_FAILED")
    polls(sid, 2)
    assert [i[0] for i in incidents(sid) if i[2]] == []


def test_keine_antwort_und_abgelehnt(admin, clean, monkeypatch):
    sid = server(admin)
    polls(sid, 1)
    monkeypatch.setenv("FAKE_SSH_DOWN", "1")
    polls(sid, 2)
    assert incidents(sid) == []
    polls(sid, 1)
    assert [(i[0], i[2]) for i in incidents(sid)] == [("host_down", True)] and "Connection refused" in incidents(sid)[0][1]
    assert "Server antwortet nicht über SSH" in admin.get("/stoerungen").text
    monkeypatch.delenv("FAKE_SSH_DOWN")
    polls(sid, 2)
    assert [(i[0], i[2]) for i in incidents(sid)] == [("host_down", False)]
    # abgelehnter Schlüssel: sofort
    monkeypatch.setenv("FAKE_SSH_DENIED", "1")
    polls(sid, 1)
    assert [(i[0], i[2]) for i in incidents(sid)][-1] == ("host_denied", True)
    monkeypatch.delenv("FAKE_SSH_DENIED")
    polls(sid, 2)
    assert not [i for i in incidents(sid) if i[2]]
    # ein Server, dessen Schlüssel noch nicht bestätigt ist, ist keine Störung
    from .test_hosts import add_ssh
    from .test_systeme import add_system
    other = add_system(admin, "Unfertig", "192.0.2.22")
    add_ssh(admin, other, address="192.0.2.22")
    for _ in range(4):
        hosts.poll(other, force=True)
    assert state(other)["level"] == "unconfirmed" and incidents(other) == []
    # der Zugang verschwindet: offene Störungen dazu enden
    monkeypatch.setenv("FAKE_SSH_DOWN", "1")
    polls(sid, 3)
    assert [i[0] for i in incidents(sid) if i[2]] == ["host_down"]
    admin.post(page(sid), data={"csrf": admin.csrf, "action": "access_delete", "kind": "ssh"})
    assert not [i for i in incidents(sid) if i[2]]


def test_schwellen(admin, clean):
    with db.get() as conn:
        assert watch.limits(conn) == {"disk_warn": 90, "disk_crit": 97, "mem_warn": 0, "load_warn": 0}
    html = admin.get(URL).text
    assert "Schwellen" in html and 'name="disk_warn" min="50" max="99" required value="90"' in html and "Server antwortet nicht über SSH" in html
    sid = server(admin)
    polls(sid, 1)
    assert state(sid)["level"] == "ok"

    def save(**fields):
        data = {"csrf": admin.csrf, "action": "limits", "disk_warn": "90", "disk_crit": "97", "mem_warn": "", "load_warn": ""}
        data.update(fields)
        return admin.post(URL, data=data, follow_redirects=True)

    for bad in ({"disk_warn": "20"}, {"disk_warn": "95", "disk_crit": "95"}, {"disk_crit": "101"}, {"mem_warn": "30"}, {"load_warn": "viel"},
                {"load_warn": "0.1"}, {"disk_warn": ""}):
        assert "Die Schwellen stimmen nicht" in save(**bad).text, bad
    with db.get() as conn:
        assert watch.limits(conn)["disk_warn"] == 90
    # die Schwellen der Platten senken: / ist zu 42 % belegt, der Pool «tank» zu 60 %
    assert "Die Schwellen sind gespeichert" in save(disk_warn="70", disk_crit="80", mem_warn="", load_warn="").text
    assert state(sid)["level"] == "ok"
    with db.get() as conn:
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('limit.disk_warn', '35')")       # tiefer, als das Formular zulässt
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('limit.disk_crit', '59')")
    entry = state(sid)
    assert entry["level"] == "critical" and sorted(entry["reasons"]) == ["/ 42 %", "tank 60 %"]
    html = admin.get("/systeme/{}".format(sid)).text
    assert "/ 42 %" in html and "level-critical\">60 %" in html
    # Arbeitsspeicher und Last: ab Werk aus, mit Komma oder Punkt
    r = save(mem_warn="50", load_warn="0,5")
    assert "gespeichert" in r.text
    with db.get() as conn:
        assert watch.limits(conn) == {"disk_warn": 90, "disk_crit": 97, "mem_warn": 50, "load_warn": 0.5}
        row = conn.execute("SELECT action, detail FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        assert (row["action"], row["detail"]) == ("watch_limits", "disk_warn=90, disk_crit=97, mem_warn=50, load_warn=0.5")
    assert state(sid)["level"] == "ok"                       # 25 % Arbeitsspeicher, Last 0.37 auf acht Prozessoren
    data = {"disks": [], "failed": [], "mem": {"percent": 96.4}, "load": [9.0, 8.4, 7.0], "os": {"cpus": 8}}
    assert hosts.level_of(data) == ("ok", [])
    assert hosts.level_of(data, {"disk_warn": 90, "disk_crit": 97, "mem_warn": 95, "load_warn": 1}) == ("warning", ["RAM 96 %", "Load 8.4 (8 CPU)"])
    assert hosts.level_of(data, {"disk_warn": 90, "disk_crit": 97, "mem_warn": 97, "load_warn": 1.5}) == ("ok", [])
    # dieselben Schwellen gelten für die Volumes einer Synology
    volume = {"volumes": [{"mount": "/volume1", "percent": 66.5}]}
    assert nas.level_of(volume)[0] == "ok" and nas.level_of(volume, {"disk_warn": 60, "disk_crit": 97})[0] == "warning"
    assert nas.level_of(volume, {"disk_warn": 50, "disk_crit": 66})[0] == "critical"
    save(mem_warn="0", load_warn="0")
    with db.get() as conn:
        assert watch.limits(conn)["mem_warn"] == 0 and watch.limits(conn)["load_warn"] == 0


class Receiver(BaseHTTPRequestHandler):
    hits = []

    def do_GET(self):
        Receiver.hits.append((self.path, self.headers.get("User-Agent", "")))
        self.send_response(503 if self.path.endswith("/kaputt") else 200)
        self.end_headers()
        self.wfile.write(b"OK")

    def log_message(self, *args):
        pass


@pytest.fixture
def receiver():
    Receiver.hits = []
    httpd = HTTPServer(("127.0.0.1", 0), Receiver)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:{}".format(httpd.server_address[1])
    httpd.shutdown()
    httpd.server_close()


def test_lebenszeichen(admin, clean, receiver, make_user):
    assert watch.beat() is None and Receiver.hits == []                   # nichts eingestellt: nichts geht hinaus
    html = admin.get(URL).text
    assert "Lebenszeichen" in html and "Jetzt aufrufen" not in html

    def save(url, minutes="5"):
        return admin.post(URL, data={"csrf": admin.csrf, "action": "heartbeat", "heartbeat_url": url, "heartbeat_minutes": minutes}, follow_redirects=True)

    assert "beginnt mit http:// oder https://" in save("ftp://beispiel.ch/x").text
    assert "zwischen 1 und 1440 Minuten" in save(receiver + "/ping/muster", "0").text
    r = save(receiver + "/ping/muster", "10")
    assert "Das Lebenszeichen ist gespeichert." in r.text and "Noch nicht aufgerufen." in r.text and "Jetzt aufrufen" in r.text
    # fällig: der Aufruf geht hinaus – ohne Angaben über Maschinist ausser dem Namen des Programms
    assert watch.beat() is True
    assert len(Receiver.hits) == 1 and Receiver.hits[0][0] == "/ping/muster" and Receiver.hits[0][1].startswith("Maschinist/")
    assert watch.beat() is None and len(Receiver.hits) == 1               # erst in zehn Minuten wieder
    with db.get() as conn:
        conn.execute("UPDATE settings SET value=datetime('now', '-11 minutes') WHERE key='heartbeat.at'")
    assert watch.beat() is True and len(Receiver.hits) == 2
    html = admin.get(URL).text
    assert "Zuletzt aufgerufen:" in html and ">läuft<" in html
    r = admin.post(URL, data={"csrf": admin.csrf, "action": "heartbeat_test"}, follow_redirects=True)
    assert "Der Aufruf ist gelungen." in r.text and len(Receiver.hits) == 3
    # die Gegenstelle meldet einen Fehler oder ist nicht da
    save(receiver + "/kaputt")
    r = admin.post(URL, data={"csrf": admin.csrf, "action": "heartbeat_test"}, follow_redirects=True)
    assert "Der Aufruf ist gescheitert: HTTP 503" in r.text and ">gescheitert<" in r.text
    save("http://127.0.0.1:9/nichts")
    assert watch.beat(force=True) is False
    with db.get() as conn:
        assert watch.heartbeat(conn)["error"]
    # ausschalten
    r = save("")
    assert ">aus<" in r.text and watch.beat(force=True) is None
    with db.get() as conn:
        assert watch.heartbeat(conn)["at"] == "" and conn.execute("SELECT detail FROM audit ORDER BY id DESC LIMIT 1").fetchone()[0] == "aus"
    # nur Administratoren
    other = make_user("ohnemeldungen", {"systeme": 2})
    assert other.post(URL, data={"csrf": other.csrf, "action": "heartbeat", "heartbeat_url": receiver}).status_code == 403
    assert other.post(URL, data={"csrf": other.csrf, "action": "limits", "disk_warn": "60", "disk_crit": "70"}).status_code == 403
