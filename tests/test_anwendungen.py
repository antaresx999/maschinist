"""Etappe E11, Teil 1: Anwendungen überwachen (Dienst und Adresse), schalten, Protokoll lesen.
Gegen das nachgestellte ssh; die Adressen gehören zu kleinen Web-Diensten auf diesem Rechner."""
import datetime
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app import apps, db, ssh

from .fake_ssh import APP_UNIT
from .test_hosts import calls, server      # noqa: F401 (calls ist eine Fixture)
from .test_systeme import add_system

URL = "/anwendungen"
STATIC = Path(__file__).parent.parent / "app" / "static"


class Site(BaseHTTPRequestHandler):
    hits = []

    def do_GET(self):
        Site.hits.append((self.path, self.headers.get("User-Agent", "")))
        if self.path.startswith("/kaputt"):
            self.send_response(503)
        elif self.path.startswith("/weiter"):
            self.send_response(302)
            self.send_header("Location", "/ok")
        else:
            self.send_response(200)
        self.end_headers()
        self.wfile.write("Alles gut – Größe geprüft".encode("utf-8"))

    def log_message(self, *args):
        pass


@pytest.fixture
def site():
    Site.hits = []
    httpd = HTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:{}".format(httpd.server_address[1])
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture
def remote(tmp_path, monkeypatch):
    path = tmp_path / "server.json"
    monkeypatch.setenv("FAKE_SSH_STATE", str(path))
    return path


def make(admin, name, sid, expect=303, **fields):
    data = {"csrf": admin.csrf, "action": "save", "name": name, "system_id": str(sid), "verify": "1"}
    data.update(fields)
    r = admin.post(URL + "/neu", data=data, follow_redirects=False)
    assert r.status_code == expect, r.text[-600:]
    return int(r.headers["location"].rsplit("/", 1)[1]) if expect == 303 else r


def entry_of(app_id):
    with db.get() as conn:
        return apps.get(conn, app_id)


def incidents():
    with db.get() as conn:
        return [(r["kind"], r["key"], r["detail"], r["closed_at"] is None) for r in
                db.all_(conn, "SELECT kind, key, detail, closed_at FROM incidents WHERE kind LIKE 'app_%' ORDER BY id")]


def audits(count):
    with db.get() as conn:
        return [(r["action"], r["username"], r["ok"], r["detail"]) for r in
                db.all_(conn, "SELECT action, username, ok, detail FROM audit ORDER BY id DESC LIMIT ?", (count,))][::-1]


def act(client, app_id, art, name=""):
    return client.post("{}/{}/eingriff".format(URL, app_id), data={"csrf": client.csrf, "art": art, "name": name}, follow_redirects=True)


def test_anlegen(admin, clean, make_user, site):
    sid = add_system(admin, "Kiste", "192.0.2.50")
    assert "Noch keine Anwendung" in admin.get(URL).text and "Neue Anwendung" in admin.get(URL).text
    assert "Dienst bei systemd" in admin.get(URL + "/neu").text
    for text, fields in (("braucht einen Namen", {"name": " "}), ("Wähle das System", {"system_id": "999"}),
                         ("endet auf .service", {"unit": "a b.service"}), ("endet auf .service", {"unit": "x.timer"}),
                         ("beginnt mit http:// oder https://", {"url": "ftp://beispiel.ch"}), ("einen Dienst, eine Adresse oder beides", {})):
        data = dict({"name": "Probe"}, **fields)
        r = make(admin, data.pop("name"), data.pop("system_id", sid), expect=400, **data)
        assert text in r.text, text
    app_id = make(admin, "Wiki", sid, unit="nginx", url=site + "/ok", expect_text="Alles gut", note="läuft im Keller")
    entry = entry_of(app_id)
    assert (entry["unit"], entry["url"], entry["expect_text"], entry["verify"], entry["system_name"]) == ("nginx.service", site + "/ok", "Alles gut", 1, "Kiste")
    assert "gibt es schon" in make(admin, "wiki", sid, expect=400, url=site + "/ok").text
    assert audits(1) == [("app_saved", "admin", 1, "Wiki")]
    # ändern und löschen
    r = admin.post("{}/{}/bearbeiten".format(URL, app_id), data={"csrf": admin.csrf, "action": "save", "name": "Wiki 2", "system_id": str(sid),
                                                                 "url": site + "/ok"}, follow_redirects=True)
    assert "Die Anwendung ist gespeichert." in r.text and entry_of(app_id)["unit"] == "" and entry_of(app_id)["verify"] == 0
    # Rechte: anlegen und ändern nur Administratoren
    writer, reader, nobody = make_user("appschreiberin", {"anwendungen": 2}), make_user("appleserin", {"anwendungen": 1}), make_user("ohneapps", {"ipmi": 2})
    for client in (writer, reader):
        assert client.get(URL).status_code == 200 and "Neue Anwendung" not in client.get(URL).text
        assert client.get(URL + "/neu").status_code == 403 and client.get("{}/{}/bearbeiten".format(URL, app_id)).status_code == 403
        assert client.post(URL + "/neu", data={"csrf": client.csrf, "name": "Fremd", "system_id": str(sid), "url": site}).status_code == 403
        assert "Bearbeiten" not in client.get("{}/{}".format(URL, app_id)).text
    assert nobody.get(URL).status_code == 403 and nobody.get("{}/{}".format(URL, app_id)).status_code == 403
    r = admin.post("{}/{}/bearbeiten".format(URL, app_id), data={"csrf": admin.csrf, "action": "delete"}, follow_redirects=True)
    assert "«Wiki 2» ist gelöscht." in r.text and entry_of(app_id) is None and admin.get("{}/{}".format(URL, app_id)).status_code == 404


def test_dienst_und_adresse(admin, clean, remote, site, calls):      # noqa: F811
    sid = server(admin)
    app_id = make(admin, "Muster-Anwendung", sid, unit=APP_UNIT, url=site + "/ok?x=1", expect_text="Größe geprüft")
    entry = entry_of(app_id)                                   # nach dem Anlegen gleich geprüft
    assert entry["level"] == "ok" and entry["running"] and entry["released"] and entry["has_ssh"] == 1
    assert entry["unit_state"] == {"frei": True, "load": "loaded", "active": "active", "sub": "running", "result": "success", "pid": 4711,
                                   "memory": 204800, "cpu_seconds": 73, "restarts": 2, "since": 1797000000, "enabled": "enabled",
                                   "description": "Muster-Anwendung", "can_reload": True}
    http = entry["http"]
    assert (http["ok"], http["status"], http["error"], http["cert_days"]) == (True, 200, "", None) and 0 <= http["ms"] < 5000
    assert Site.hits[-1][0] == "/ok?x=1" and Site.hits[-1][1].startswith("Maschinist/")
    assert "192.0.2.21 dienste " + APP_UNIT in calls.read_text()
    # mehrere Anwendungen eines Systems: ein Aufruf für alle ihre Dienste
    other = make(admin, "Unbekannt", sid, unit="gibt-es-nicht.service")
    calls.write_text("")
    assert apps.poll_system(sid) == 2 and calls.read_text().count(" dienste ") == 1
    assert "dienste gibt-es-nicht.service " + APP_UNIT in calls.read_text()
    missing = entry_of(other)
    assert missing["level"] == "critical" and missing["unit_state"]["load"] == "not-found" and not missing["released"]
    assert "Diesen Dienst gibt es auf dem Server nicht." in admin.get("{}/{}".format(URL, other)).text
    # die Seiten
    html = admin.get(URL).text
    assert "Muster-Anwendung" in html and "Server Linux" in html and "HTTP 200" in html and "200 MiB" in html
    html = admin.get("{}/{}".format(URL, app_id)).text
    for text in ("muster-app.service", "running", "200 MiB", "73 s", "Neustarts durch systemd", "Zum Schalten freigegeben", "HTTP 200",
                 "steht in der Antwort", "Neu starten", "Stoppen", "Neu laden", "Protokoll lesen", "Antwortzeit (ms)"):
        assert text in html, text
    assert ">Starten<" not in html and "Dienst zum Schalten freigeben" not in html
    assert "Arbeitsspeicher (MiB)" in admin.get("{}/{}?wert=mem".format(URL, app_id)).text
    with db.get() as conn:
        names = sorted(r[0] for r in conn.execute("SELECT DISTINCT metric FROM samples WHERE metric LIKE 'app:%'"))
        assert names == ["app:{}:mem".format(app_id), "app:{}:ms".format(app_id)]
        assert apps.counts(conn) == {"total": 2, "down": 1, "trouble": 0}
    assert "Anwendungen" in admin.get("/").text and "gestört" in admin.get("/").text
    r = admin.post("{}/{}".format(URL, app_id), data={"csrf": admin.csrf}, follow_redirects=True)
    assert "Die Anwendung ist geprüft." in r.text


def test_stoerungen(admin, clean, remote, site, monkeypatch):
    sid = server(admin)
    app_id = make(admin, "Muster-Anwendung", sid, unit=APP_UNIT, url=site + "/ok", expect_text="Alles gut")
    apps.poll_system(sid)
    assert incidents() == []
    # der Dienst steht: nach zwei Messungen eine Störung, je Anwendung eine
    assert "«Muster-Anwendung» ist angehalten." in act(admin, app_id, "stop", "Muster-Anwendung").text        # prüft danach gleich einmal
    assert entry_of(app_id)["level"] == "critical" and incidents() == []
    apps.poll_system(sid)
    assert incidents() == [("app_unit", "Muster-Anwendung", "muster-app.service inactive", True)]
    assert "Dienst einer Anwendung läuft nicht" in admin.get("/stoerungen").text and "Muster-Anwendung" in admin.get("/stoerungen").text
    assert "«Muster-Anwendung» läuft." in act(admin, app_id, "start").text
    apps.poll_system(sid)
    assert incidents() == [("app_unit", "Muster-Anwendung", "muster-app.service inactive", False)]
    # die Adresse: falscher Status, fehlender Text, keine Antwort
    with db.get() as conn:
        conn.execute("UPDATE apps SET url=? WHERE id=?", (site + "/kaputt", app_id))
    apps.poll_system(sid)
    apps.poll_system(sid)
    assert incidents()[-1] == ("app_http", "Muster-Anwendung", "HTTP 503", True)
    assert "HTTP 503" in admin.get("{}/{}".format(URL, app_id)).text
    with db.get() as conn:
        conn.execute("UPDATE apps SET url=?, expect_text='Nicht da' WHERE id=?", (site + "/ok", app_id))
    apps.poll_system(sid)
    assert entry_of(app_id)["http"]["error"] == "text" and incidents()[-1][2] == "HTTP 200, Text fehlt"
    assert "fehlt in der Antwort" in admin.get("{}/{}".format(URL, app_id)).text
    with db.get() as conn:
        conn.execute("UPDATE apps SET url='http://127.0.0.1:9/nichts', expect_text='' WHERE id=?", (app_id,))
    apps.poll_system(sid)
    assert entry_of(app_id)["http"]["status"] is None and "refused" in entry_of(app_id)["http"]["error"].lower()
    assert "keine Antwort" in admin.get(URL).text
    # eine Weiterleitung gilt als Antwort; Maschinist folgt ihr nicht
    with db.get() as conn:
        conn.execute("UPDATE apps SET url=? WHERE id=?", (site + "/weiter", app_id))
    hits = len(Site.hits)
    apps.poll_system(sid)
    apps.poll_system(sid)
    assert entry_of(app_id)["http"]["status"] == 302 and entry_of(app_id)["http"]["ok"] and len(Site.hits) == hits + 2
    assert incidents()[-1][3] is False
    # antwortet der Server nicht, weiss Maschinist über den Dienst nichts – das ist keine Störung der Anwendung
    monkeypatch.setenv("FAKE_SSH_DOWN", "1")
    for _ in range(3):
        apps.poll_system(sid)
    entry = entry_of(app_id)
    assert entry["level"] == "unknown" and "[silent]" in entry["unit_error"] and not [i for i in incidents() if i[3]]
    assert "Der Dienst liess sich nicht lesen:" in admin.get("{}/{}".format(URL, app_id)).text
    monkeypatch.delenv("FAKE_SSH_DOWN")
    # umbenennen und löschen beenden offene Störungen unter dem alten Namen
    act(admin, app_id, "stop", "Muster-Anwendung")
    apps.poll_system(sid)
    assert [i[:2] for i in incidents() if i[3]] == [("app_unit", "Muster-Anwendung")]
    admin.post("{}/{}/bearbeiten".format(URL, app_id), data={"csrf": admin.csrf, "action": "save", "name": "Anders", "system_id": str(sid), "unit": APP_UNIT})
    assert not [i for i in incidents() if i[3]]
    apps.poll_system(sid)
    assert [i[:2] for i in incidents() if i[3]] == [("app_unit", "Anders")]
    admin.post("{}/{}/bearbeiten".format(URL, app_id), data={"csrf": admin.csrf, "action": "delete"})
    assert not [i for i in incidents() if i[3]]


def test_schalten_und_protokoll(admin, clean, remote, calls, monkeypatch, make_user):      # noqa: F811
    sid = server(admin)
    app_id = make(admin, "Muster-Anwendung", sid, unit=APP_UNIT)
    here = "{}/{}".format(URL, app_id)
    # neu starten und stoppen: erst mit dem eingetippten Namen
    page = admin.get(here + "/eingriff?art=restart").text
    assert "Neu starten: Muster-Anwendung" in page and "kurz nicht erreichbar" in page and "Zur Bestätigung den Namen" in page
    calls.write_text("")
    r = admin.post(here + "/eingriff", data={"csrf": admin.csrf, "art": "restart", "name": "falsch"})
    assert r.status_code == 400 and "Es wurde nichts gesendet" in r.text and " app " not in calls.read_text()
    assert "«Muster-Anwendung» ist neu gestartet." in act(admin, app_id, "restart", "muster-anwendung").text
    assert "192.0.2.21 app restart " + APP_UNIT in calls.read_text() and audits(1) == [("app_action", "admin", 1, "restart Muster-Anwendung")]
    assert "«Muster-Anwendung» hat neu geladen." in act(admin, app_id, "reload").text              # neu laden und starten ohne Namen
    assert act(admin, app_id, "stop").status_code == 400
    assert "ist angehalten" in act(admin, app_id, "stop", "Muster-Anwendung").text
    html = admin.get(here).text
    assert ">Starten<" in html and "Stoppen" not in html and "inactive" in html
    assert admin.post(here + "/eingriff", data={"csrf": admin.csrf, "art": "kill"}).status_code == 400
    # ein Dienst, der nicht neu laden kann: Maschinist bietet es gar nicht erst an
    monkeypatch.setenv("FAKE_SSH_NORELOAD", "1")
    act(admin, app_id, "start")
    html = admin.get(here).text
    assert "Neu laden" not in html and "Neu starten" in html and entry_of(app_id)["unit_state"]["can_reload"] is False
    r = act(admin, app_id, "reload")                               # verlangt es doch jemand, sagt der Server, warum es nicht geht
    assert "Das ging nicht:" in r.text and "Job type reload is not applicable" in r.text
    monkeypatch.delenv("FAKE_SSH_NORELOAD")
    act(admin, app_id, "stop", "Muster-Anwendung")
    # der Dienst kommt nicht hoch
    monkeypatch.setenv("FAKE_SSH_APPFAIL", "1")
    r = act(admin, app_id, "start")
    assert "Das ging nicht:" in r.text and "control process exited" in r.text and audits(1)[0][:3] == ("app_action", "admin", 0)
    monkeypatch.delenv("FAKE_SSH_APPFAIL")
    act(admin, app_id, "start")
    # das Protokoll: nur mit Schreibrecht, und das Lesen steht im Protokoll von Maschinist
    html = admin.get(here + "?protokoll=1").text
    assert "lauscht auf Port 8080 – Größe geprüft" in html and "muster-app[4711]: [ende]" in html and "Neu lesen" in html
    assert "192.0.2.21 protokoll {} 200".format(APP_UNIT) in calls.read_text() and audits(1) == [("app_log", "admin", 1, "Muster-Anwendung")]
    writer, reader = make_user("appschalterin", {"anwendungen": 2}), make_user("appzuschauerin", {"anwendungen": 1})
    html = reader.get(here + "?protokoll=1").text
    assert "Muster-Anwendung" in html and "lauscht auf Port" not in html and "/eingriff" not in html and "Protokoll lesen" not in html
    with db.get() as conn:                                         # kein Eintrag für die Leserin: Sie hat nichts gelesen
        assert conn.execute("SELECT COUNT(*) FROM audit WHERE action='app_log' AND username='appzuschauerin'").fetchone()[0] == 0
    assert reader.get(here + "/eingriff?art=stop").status_code == 403 and act(reader, app_id, "start").status_code == 403
    assert "lauscht auf Port" in writer.get(here + "?protokoll=1").text and "ist neu gestartet" in act(writer, app_id, "restart", "Muster-Anwendung").text
    assert admin.post(here + "/eingriff", data={"csrf": "falsch", "art": "start"}).status_code == 400
    # der Server hat den Dienst nicht freigegeben: lesen ja, schalten nein – und die Anleitung für den Administrator
    monkeypatch.setenv("FAKE_SSH_UNLISTED", "1")
    apps.poll_system(sid)
    assert not entry_of(app_id)["released"] and entry_of(app_id)["level"] == "ok"
    html = admin.get(here).text
    assert "/eingriff" not in html and "Dienst zum Schalten freigeben" in html and "echo 'muster-app.service' &gt;&gt; /etc/maschinist/dienste" in html
    assert "nicht zum Schalten freigegeben" in writer.get(here).text and "Dienst zum Schalten freigeben" not in writer.get(here).text
    r = act(admin, app_id, "restart", "Muster-Anwendung")           # verlangt es doch jemand, lehnt der Server ab
    assert "Das ging nicht: Der Server hat diesen Dienst nicht freigegeben" in r.text
    before = audits(1)
    assert "Protokoll des Dienstes" not in admin.get(here + "?protokoll=1").text and audits(1) == before     # das Protokoll fragt Maschinist dann gar nicht erst an
    monkeypatch.delenv("FAKE_SSH_UNLISTED")
    # die ältere Fassung des Programms auf dem Server schaltet keine Dienste von Anwendungen
    monkeypatch.setenv("FAKE_SSH_PFLEGEN", "4")
    from app import hosts
    hosts.poll(sid, force=True)
    apps.poll_system(sid)
    html = admin.get(here).text
    assert "/eingriff" not in html and "kann erst die neuere Fassung des Programms" in html and "?protokoll=1" not in html
    # auf dem Server fehlt die Freigabe zum Ändern ganz (kein maschinist-pflegen): Der Dienst steht in der Liste, aber
    # schalten geht nicht – und Maschinist sagt, woran es liegt, statt von einer älteren Fassung zu reden
    monkeypatch.delenv("FAKE_SSH_PFLEGEN")
    monkeypatch.setenv("FAKE_SSH_LOCKED", "1")
    hosts.poll(sid, force=True)
    apps.poll_system(sid)
    entry = entry_of(app_id)
    assert entry["released"] and entry["level"] == "ok"
    html = admin.get(here).text
    assert "/eingriff" not in html and "?protokoll=1" not in html and "neuere Fassung" not in html
    assert "«maschinist-pflegen» oder die sudo-Regel dazu fehlt" in html and "Schritt 4" in html and "#zugang-ssh" in html
    assert "#zugang-ssh" not in writer.get(here).text and "sudo-Regel dazu fehlt" in writer.get(here).text
    assert "Das ging nicht: Auf diesem Server darf Maschinist nichts ändern" in act(admin, app_id, "restart", "Muster-Anwendung").text


def _certificate(tmp_path, days):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=days)).sign(key, hashes.SHA256()))
    cert_file, key_file = tmp_path / "zert.pem", tmp_path / "schluessel.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(cert_file), str(key_file)


def test_zertifikat(admin, clean, tmp_path):
    """Eine Adresse mit selbst ausgestelltem Zertifikat, das in zehn Tagen abläuft."""
    cert_file, key_file = _certificate(tmp_path, 10)
    httpd = HTTPServer(("127.0.0.1", 0), Site)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = "https://127.0.0.1:{}/ok".format(httpd.server_address[1])
    try:
        strict = apps.check_http(url)
        assert not strict["ok"] and strict["error"].startswith("Zertifikat:") and strict["status"] is None
        loose = apps.check_http(url, "Alles gut", verify=False)
        assert loose["ok"] and loose["status"] == 200 and loose["cert_days"] in (9, 10)
        sid = add_system(admin, "Kiste", "192.0.2.50")              # ein System ohne SSH: nur die Adresse
        app_id = make(admin, "Geheimseite", sid, url=url, verify="0")
        entry = entry_of(app_id)
        assert entry["level"] == "warning" and entry["http"]["cert_days"] in (9, 10) and not entry["has_ssh"]
        assert incidents() == [("app_cert", "Geheimseite", "{} d".format(entry["http"]["cert_days"]), True)]
        html = admin.get("{}/{}".format(URL, app_id)).text
        assert "gilt noch" in html and "Das Zertifikat wird bei dieser Adresse nicht geprüft." in html and "Dienst bei systemd" not in html
        # mit Prüfung des Zertifikats ist dieselbe Adresse gestört
        admin.post("{}/{}/bearbeiten".format(URL, app_id), data={"csrf": admin.csrf, "action": "save", "name": "Geheimseite", "system_id": str(sid),
                                                                 "url": url, "verify": "1"})
        assert entry_of(app_id)["level"] == "critical" and "Zertifikat:" in admin.get("{}/{}".format(URL, app_id)).text
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_antwort_und_skripte():
    text = ("maschinist-lesen 7 dienste\n[dienst a.service]\nfrei=1\nLoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\n"
            "MainPID=0\nMemoryCurrent=[not set]\nCPUUsageNSec=18446744073709551615\nNRestarts=5\nActiveEnterTimestamp=\nUnitFileState=disabled\n"
            "Description=Etwas = mit Gleichheitszeichen\n[dienst b@1.service]\nfrei=0\nActiveState=active\nMemoryCurrent=1048576\n[ende]\n")
    found = apps.parse_units(text)
    assert list(found) == ["a.service", "b@1.service"] and found["b@1.service"]["memory"] == 1024 and not found["b@1.service"]["frei"]
    assert found["a.service"] == {"frei": True, "load": "loaded", "active": "failed", "sub": "failed", "result": "exit-code", "pid": None,
                                  "memory": None, "cpu_seconds": None, "restarts": 5, "since": None, "enabled": "disabled",
                                  "description": "Etwas = mit Gleichheitszeichen", "can_reload": True}
    assert apps.parse_units("maschinist-lesen 8 dienste\n[dienst a.service]\nCanReload=no\n[ende]\n")["a.service"]["can_reload"] is False
    for bad in ("", "maschinist-lesen 7 lesen\n[ende]\n", "maschinist-lesen 7 dienste\n[dienst a.service]\nfrei=1\n"):
        with pytest.raises(ssh.SshError):
            apps.parse_units(bad)
    assert apps.http_reason({"ok": True}) == "" and apps.http_reason({"error": "status", "status": 500}) == "HTTP 500"
    # der Torwächter: was er annimmt und was er abweist
    gate, env = STATIC / "maschinist-lesen.sh", {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
    for verb, code in (("app restart a.service", 65), ("app stop a.service", 65), ("protokoll a.service", 65), ("protokoll a.service 200", 65),
                       ("app kill a.service", 64), ("app restart", 64), ("app restart a.service b.service", 64), ("app restart -a.service", 64),
                       ("protokoll a.service 99999", 64), ("protokoll a", 64), ("dienste", 64), ("dienste a", 64), ("dienste a.service ;id", 64)):
        out = subprocess.run(["sh", str(gate)], capture_output=True, text=True, env=dict(env, SSH_ORIGINAL_COMMAND=verb))
        assert out.returncode == code and (code != 64 or out.stdout == ""), verb
    many = "dienste " + " ".join("a{}.service".format(n) for n in range(21))
    assert subprocess.run(["sh", str(gate)], capture_output=True, text=True, env=dict(env, SSH_ORIGINAL_COMMAND=many)).returncode == 64
    assert ssh.VERBS["dienste"].fullmatch("a.service b.service") and not ssh.VERBS["dienste"].fullmatch("a.service  b.service")
    assert ssh.VERBS["app"].fullmatch("restart a.service") and not ssh.VERBS["app"].fullmatch("kill a.service")
    root = (STATIC / "maschinist-pflegen.sh").read_text(encoding="utf-8")
    assert "/etc/maschinist/dienste" in root and "grep -qxF" in root and "-perm /022" in root and "exit 67" in root
