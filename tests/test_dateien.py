"""Etappe E11, Teil 2: Konfigurationsdateien lesen und schreiben – mit Vergleich, Fassungen und Rückweg – und eigene
Aktionen auslösen. Was davon geht, bestimmt der Server; hier antwortet das nachgestellte ssh."""
import base64
import html
import json
import re

import pytest

from app import appfiles, apps, apptemplates, config, db, ssh

from .fake_ssh import ACTIONS, APP_CONF, APP_UNIT, FILES
from .test_anwendungen import audits, entry_of, make, remote      # noqa: F401 (remote ist eine Fixture)
from .test_hosts import calls, server      # noqa: F401 (calls ist eine Fixture)
from .test_systeme import add_system

URL = "/anwendungen"
ORIGINAL = FILES[APP_CONF].decode("utf-8")
BINARY, MISSING, FOREIGN = "/etc/muster-app/bild.bin", "/etc/muster-app/fehlt.conf", "/etc/shadow"
MARK = '<span class="tag level-warning">nicht freigegeben</span>'


def app_with(admin, sid, files=APP_CONF, actions="cache-leeren | Zwischenspeicher leeren", **more):
    return make(admin, "Muster-Anwendung", sid, unit=APP_UNIT, files=files, actions=actions, **more)


def file_id(app_id, path=APP_CONF):
    with db.get() as conn:
        return next(f["id"] for f in apps.files(conn, app_id) if f["path"] == path)


def action_id(app_id, name="cache-leeren"):
    with db.get() as conn:
        return next(a["id"] for a in apps.actions(conn, app_id) if a["name"] == name)


def page(app_id, path=APP_CONF):
    return "{}/{}/datei/{}".format(URL, app_id, file_id(app_id, path))


def on_server(remote, path=APP_CONF):      # noqa: F811
    """Was der nachgestellte Server in der Datei stehen hat."""
    stored = json.loads(remote.read_text()).get("files", {}) if remote.exists() else {}
    return base64.b64decode(stored[path]).decode("utf-8") if path in stored else FILES[path].decode("utf-8")


def versions(app_id, path=APP_CONF):
    fid = file_id(app_id, path)
    with db.get() as conn:
        return [(v["origin"], v["username"], v["size"]) for v in appfiles.versions(conn, fid)][::-1]


def save(admin, app_id, content, base=None, expect=303, follow=True, **fields):
    """Schickt das Formular der Datei ab: ohne ``action`` der Vergleich, mit action='write' das Schreiben."""
    data = dict(fields, csrf=admin.csrf, content=content, base=base or appfiles.sha256(on_disk[0].encode("utf-8")))
    r = admin.post(page(app_id), data=data, follow_redirects=False)
    assert r.status_code == expect, r.text[-600:]
    return admin.get(r.headers["location"]) if expect == 303 and follow else r


on_disk = [ORIGINAL]        # die Fassung, von der der nächste Aufruf von save ausgeht


@pytest.fixture(autouse=True)
def _fresh():
    on_disk[0] = ORIGINAL


def test_angaben_der_anwendung(admin, clean, remote, make_user):      # noqa: F811
    sid, other = server(admin), add_system(admin, "Zweite", "192.0.2.50")
    for text, fields in (("geht nicht als Datei", {"files": "etc/muster.conf"}), ("geht nicht als Datei", {"files": "/etc/mit leer.conf"}),
                         ("geht nicht als Datei", {"files": "/etc/../shadow"}), ("geht nicht als Datei", {"files": "/etc/a;b"}),
                         ("geht nicht als Datei", {"files": "/etc/" + "a" * 400}), ("geht nicht als Datei", {"files": "/etc/muster/"}),
                         ("geht nicht als Name einer Aktion", {"actions": "Cache"}), ("geht nicht als Name einer Aktion", {"actions": "| Nur Bezeichnung"}),
                         ("geht nicht als Name einer Aktion", {"actions": "a\na | zweimal"}), ("geht nicht als Name einer Aktion", {"actions": "rm -rf"}),
                         ("höchstens 20 Dateien", {"files": "\n".join("/etc/d{}".format(n) for n in range(21))}),
                         ("höchstens 20 Dateien", {"actions": "\n".join("a{}".format(n) for n in range(21))})):
        r = make(admin, "Probe", sid, expect=400, unit=APP_UNIT, **fields)
        assert text in r.text, text
    app_id = app_with(admin, sid, files="  {0} \r\n\r\n{1}\r\n{0}".format(APP_CONF, BINARY), actions="cache-leeren | Zwischenspeicher   leeren\r\nkaputt")
    with db.get() as conn:
        assert [f["path"] for f in apps.files(conn, app_id)] == [BINARY, APP_CONF]
        assert [(a["name"], a["label"]) for a in apps.actions(conn, app_id)] == [("cache-leeren", "Zwischenspeicher leeren"), ("kaputt", "kaputt")]
    form = admin.get("{}/{}/bearbeiten".format(URL, app_id)).text
    assert "{}\n{}</textarea>".format(BINARY, APP_CONF) in form and "cache-leeren | Zwischenspeicher leeren\nkaputt</textarea>" in form
    # eine Datei, die bleibt, behält ihre Fassungen; eine, die aus der Liste fällt, verliert sie
    admin.get(page(app_id))
    kept = file_id(app_id)
    change = {"csrf": admin.csrf, "action": "save", "name": "Muster-Anwendung", "system_id": str(sid), "unit": APP_UNIT, "verify": "1"}
    admin.post("{}/{}/bearbeiten".format(URL, app_id), data=dict(change, files=APP_CONF + "\n/etc/muster-app/neu.conf", actions="kaputt | Geht schief"))
    assert file_id(app_id) == kept and versions(app_id) == [("found", "", len(FILES[APP_CONF]))]
    with db.get() as conn:
        assert [f["path"] for f in apps.files(conn, app_id)] == [APP_CONF, "/etc/muster-app/neu.conf"]
        assert [(a["name"], a["label"]) for a in apps.actions(conn, app_id)] == [("kaputt", "Geht schief")]
    # auf einem anderen System ist es eine andere Datei: Die Fassungen gehen nicht mit
    admin.post("{}/{}/bearbeiten".format(URL, app_id), data=dict(change, system_id=str(other), files=APP_CONF))
    assert versions(app_id) == []
    admin.post("{}/{}/bearbeiten".format(URL, app_id), data=dict(change))
    with db.get() as conn:
        assert apps.files(conn, app_id) == [] and apps.actions(conn, app_id) == []
        assert conn.execute("SELECT COUNT(*) FROM app_file_versions").fetchone()[0] == 0


def test_freigaben(admin, clean, remote, calls, make_user, monkeypatch):      # noqa: F811
    sid = server(admin)
    app_id = app_with(admin, sid, files="{}\n{}".format(APP_CONF, FOREIGN), actions="cache-leeren | Zwischenspeicher leeren\nnicht-da | Gibt es nicht")
    with db.get() as conn:
        rel = apps.releases(conn, sid)
    assert rel["lists"] == {"dateien": "ok", "aktionen": "ok"} and rel["files"] == sorted(FILES) and rel["actions"] == ACTIONS and not rel["error"]
    assert "192.0.2.21 freigaben" in calls.read_text()
    shown = admin.get("{}/{}".format(URL, app_id)).text
    assert 'href="{}"'.format(page(app_id)) in shown and "Fassungen: 0" in shown
    assert 'href="{}"'.format(page(app_id, FOREIGN)) not in shown and shown.count(MARK) == 2
    assert html.escape(ACTIONS["cache-leeren"]) in shown and 'href="{}/{}/aktion/{}"'.format(URL, app_id, action_id(app_id)) in shown
    assert 'href="{}/{}/aktion/{}"'.format(URL, app_id, action_id(app_id, "nicht-da")) not in shown
    assert "Dateien und Aktionen freigeben" in shown and "echo '{}' &gt;&gt; /etc/maschinist/dateien".format(FOREIGN) in shown
    assert "echo 'nicht-da /pfad/zum/befehl' &gt;&gt; /etc/maschinist/aktionen" in shown and APP_CONF + "' &gt;&gt;" not in shown
    # wer nicht Administrator ist, sieht weder Dateien noch Aktionen
    writer = make_user("dateischreiberin", {"anwendungen": 2})
    seen = writer.get("{}/{}".format(URL, app_id)).text
    assert "Konfigurationsdateien" not in seen and "Eigene Aktionen" not in seen and APP_CONF not in seen
    for path in (page(app_id), "{}/{}/aktion/{}".format(URL, app_id, action_id(app_id))):
        assert writer.get(path).status_code == 403 and writer.post(path, data={"csrf": writer.csrf, "content": "x", "base": "0" * 64}).status_code == 403
    # der Server gibt nichts frei
    monkeypatch.setenv("FAKE_SSH_NOFILES", "1")
    apps.poll_system(sid)
    shown = admin.get("{}/{}".format(URL, app_id)).text
    assert shown.count(MARK) == 4 and 'href="{}"'.format(page(app_id)) not in shown
    monkeypatch.delenv("FAKE_SSH_NOFILES")
    monkeypatch.setenv("FAKE_SSH_UNSAFE", "1")
    apps.poll_system(sid)
    assert "gehört nicht root" in admin.get("{}/{}".format(URL, app_id)).text
    monkeypatch.delenv("FAKE_SSH_UNSAFE")
    # ältere Programme auf dem Server: Maschinist fragt gar nicht erst und sagt, was fehlt
    for name, value in (("FAKE_SSH_LESEN", "8"), ("FAKE_SSH_PFLEGEN", "5")):
        monkeypatch.setenv(name, value)
        admin.post("/systeme/{}".format(sid), data={"csrf": admin.csrf})        # neu lesen: Der Server nennt seine Fassungen
        calls.write_text("")
        apps.poll_system(sid)
        shown = admin.get("{}/{}".format(URL, app_id)).text
        assert "kennen erst die neueren Fassungen" in shown and 'href="{}"'.format(page(app_id)) not in shown, name
        assert ("freigaben" in calls.read_text()) == (name == "FAKE_SSH_PFLEGEN")       # die Liste lesen kann schon «maschinist-lesen» 9
        monkeypatch.delenv(name)
    monkeypatch.setenv("FAKE_SSH_LOCKED", "1")
    admin.post("/systeme/{}".format(sid), data={"csrf": admin.csrf})
    assert "Das Programm «maschinist-pflegen» oder die sudo-Regel dazu fehlt" in admin.get("{}/{}".format(URL, app_id)).text


def test_datei_lesen(admin, clean, remote, calls):      # noqa: F811
    sid = server(admin)
    app_id = app_with(admin, sid, files="\n".join((APP_CONF, BINARY, MISSING, FOREIGN)))
    shown = admin.get(page(app_id)).text
    assert "<textarea" in shown and html.escape(ORIGINAL) in shown and "muster:muster · 640" in shown and "{} Bytes".format(len(FILES[APP_CONF])) in shown
    assert 'name="base" value="{}"'.format(appfiles.sha256(FILES[APP_CONF])) in shown and "so vorgefunden" in shown and "auf dem Server" in shown
    assert "192.0.2.21 datei lesen " + APP_CONF in calls.read_text()
    assert audits(1) == [("app_file_read", "admin", 1, "Muster-Anwendung: " + APP_CONF)]
    admin.get(page(app_id))
    assert versions(app_id) == [("found", "", len(FILES[APP_CONF]))]            # zweimal ansehen ist eine Fassung
    with db.get() as conn:                                                      # und die liegt verschlüsselt in der Datenbank
        stored = conn.execute("SELECT content FROM app_file_versions").fetchone()[0]
    assert "passwort" not in stored and "erfunden" not in stored and stored.startswith("v1:")
    # keine Textdatei: nicht gezeigt, nicht geändert
    shown = admin.get(page(app_id, BINARY)).text
    assert "keine Textdatei" in shown and "<textarea" not in shown and versions(app_id, BINARY) == []
    # freigegeben, aber nicht da – und gar nicht freigegeben
    shown = admin.get(page(app_id, MISSING)).text
    assert "Die Datei liess sich nicht lesen:" in shown and "gibt es nicht als gewöhnliche Datei" in shown and "<textarea" not in shown
    shown = admin.get(page(app_id, FOREIGN)).text
    assert "Der Server hat diese Datei nicht freigegeben" in shown and "/etc/maschinist/dateien" in shown and "<textarea" not in shown
    assert audits(1) == [("app_file_read", "admin", 0, "Muster-Anwendung: " + FOREIGN)]
    assert admin.get("{}/{}/datei/9999".format(URL, app_id)).status_code == 404


def test_datei_schreiben(admin, clean, remote, calls, monkeypatch):      # noqa: F811
    sid = server(admin)
    app_id = app_with(admin, sid)
    admin.get(page(app_id))
    # unverändert – auch wenn der Browser die Zeilenenden als CR LF schickt
    assert "Es hat sich nichts geändert." in save(admin, app_id, ORIGINAL.replace("\n", "\r\n")).text
    changed = ORIGINAL.replace("port = 8080", "port = 9090") + "neu = ja\n"
    # erster Schritt: der Vergleich – geschrieben ist noch nichts
    r = save(admin, app_id, changed.replace("\n", "\r\n"), expect=200)
    assert "Änderung ansehen" in r.text and '<span class="d-del">-port = 8080</span>' in r.text and '<span class="d-add">+port = 9090</span>' in r.text
    assert '<span class="d-add">+neu = ja</span>' in r.text and "2 Zeilen kommen dazu, 1 fallen weg" in r.text
    assert "Danach den Dienst {} neu starten".format(APP_UNIT) in r.text and html.escape(changed) in r.text
    assert on_server(remote) == ORIGINAL and "datei schreiben" not in calls.read_text()
    # zweiter Schritt: schreiben
    r = save(admin, app_id, changed.replace("\n", "\r\n"), action="write")
    assert "Die Datei ist geschrieben." in r.text and on_server(remote) == changed and html.escape(changed) in r.text
    assert "192.0.2.21 datei schreiben {} {}".format(APP_CONF, appfiles.sha256(ORIGINAL.encode("utf-8"))) in calls.read_text()
    assert changed not in calls.read_text() and "9090" not in calls.read_text()        # der Inhalt steht nie auf der Befehlszeile
    assert versions(app_id) == [("found", "", len(ORIGINAL.encode("utf-8"))), ("written", "admin", len(changed.encode("utf-8")))]
    assert audits(2)[0] == ("app_file_write", "admin", 1, "Muster-Anwendung: {} ({} → {} Bytes)".format(APP_CONF, len(ORIGINAL.encode("utf-8")), len(changed.encode("utf-8"))))
    assert "geschrieben von" in r.text and "Ins Feld holen" in r.text
    # eine frühere Fassung ins Feld holen und zurückschreiben
    fid = file_id(app_id)
    with db.get() as conn:
        first = appfiles.versions(conn, fid)[-1]["id"]
    r = admin.get("{}?fassung={}".format(page(app_id), first))
    assert "Im Feld steht die Fassung vom" in r.text and html.escape(ORIGINAL) in r.text and 'name="base" value="{}"'.format(appfiles.sha256(changed.encode("utf-8"))) in r.text
    on_disk[0] = changed
    r = save(admin, app_id, ORIGINAL, expect=200)
    assert '<span class="d-add">+port = 8080</span>' in r.text and '<span class="d-del">-neu = ja</span>' in r.text
    assert "Die Datei ist geschrieben." in save(admin, app_id, ORIGINAL, action="write").text and on_server(remote) == ORIGINAL
    assert [v[0] for v in versions(app_id)] == ["found", "written", "written"]
    on_disk[0] = ORIGINAL
    # jemand hat die Datei auf dem Server geändert, seit sie gelesen wurde: nichts geschrieben
    monkeypatch.setenv("FAKE_SSH_ELSEWHERE", "1")
    r = save(admin, app_id, changed, action="write", follow=False)
    monkeypatch.delenv("FAKE_SSH_ELSEWHERE")
    assert "hat sich auf dem Server inzwischen geändert" in admin.get(page(app_id)).text and on_server(remote) == ORIGINAL
    assert audits(2)[0][:3] == ("app_file_write", "admin", 0)
    # eine Fassung, die Maschinist nicht kennt; zu viel; die falsche Prüfung der Herkunft
    assert "kennt die Fassung nicht mehr" in save(admin, app_id, changed, base="0" * 64, action="write").text
    assert "kennt die Fassung nicht mehr" in save(admin, app_id, changed, base="unsinn", action="write").text
    assert "grösser als 256 KiB" in save(admin, app_id, "x" * (appfiles.SIZE_MAX + 1), action="write").text and on_server(remote) == ORIGINAL
    assert admin.post(page(app_id), data={"csrf": "falsch", "content": changed, "base": "0" * 64, "action": "write"}).status_code == 400
    # ohne freigegebenen Dienst gibt es das Neustarten nicht
    monkeypatch.setenv("FAKE_SSH_UNLISTED", "1")
    apps.poll_system(sid)
    assert "Danach den Dienst" not in save(admin, app_id, changed, expect=200).text


def test_rueckweg(admin, clean, remote, calls):      # noqa: F811
    """Kommt der Dienst mit der neuen Fassung nicht hoch, spielt Maschinist die bisherige zurück und startet ihn wieder."""
    sid = server(admin)
    app_id = app_with(admin, sid)
    admin.get(page(app_id))
    good = ORIGINAL + "neu = ja\n"
    r = save(admin, app_id, good, action="write", restart="1")
    assert "Die Datei ist geschrieben, «Muster-Anwendung» ist neu gestartet." in r.text and on_server(remote) == good
    assert "192.0.2.21 app restart " + APP_UNIT in calls.read_text() and entry_of(app_id)["running"]
    on_disk[0] = good
    bad = good + "kaputt = 1\n"
    r = save(admin, app_id, bad, action="write", restart="1")
    assert "kam mit der neuen Fassung nicht hoch" in r.text and "Maschinist hat die bisherige zurückgespielt; der Dienst läuft wieder." in r.text
    assert on_server(remote) == good and entry_of(app_id)["running"] and html.escape(good) in r.text
    assert versions(app_id) == [("found", "", len(ORIGINAL.encode())), ("written", "admin", len(good.encode())),
                                ("written", "admin", len(bad.encode())), ("restored", "admin", len(good.encode()))]
    trail = [(a[0], a[2]) for a in audits(5)[:4]]         # danach steht noch das Lesen der Seite
    assert trail == [("app_file_write", 1), ("app_action", 0), ("app_file_write", 1), ("app_action", 1)]
    assert "zurückgespielt, ausgelöst von" in r.text
    # ohne Haken wird nur geschrieben – der Dienst läuft mit der alten Fassung weiter, bis ihn jemand neu startet
    r = save(admin, app_id, bad, action="write")
    assert "Die Datei ist geschrieben." in r.text and on_server(remote) == bad and entry_of(app_id)["running"]


def test_aktionen(admin, clean, remote, calls, monkeypatch):      # noqa: F811
    monkeypatch.setenv("FAKE_SSH_PFLEGEN", "6")         # ohne eigenen Lauf: Die Aktion läuft sofort (tests/test_laeufe.py prüft den Lauf)
    sid = server(admin)
    app_id = app_with(admin, sid, actions="cache-leeren | Zwischenspeicher leeren\nkaputt | Geht schief\nlange-sache\nnicht-da | Gibt es nicht")
    url = lambda name: "{}/{}/aktion/{}".format(URL, app_id, action_id(app_id, name))      # noqa: E731
    form = admin.get(url("cache-leeren")).text
    assert "Zwischenspeicher leeren: Muster-Anwendung" in form and html.escape(ACTIONS["cache-leeren"]) in form and "nennt dem Server nur den Namen" in form
    assert "aktion" not in calls.read_text()
    r = admin.post(url("cache-leeren"), data={"csrf": admin.csrf})
    assert "Die Aktion ist gelaufen, ohne Fehler." in r.text and "3 Einträge entfernt – Größe geprüft\n[ende]\nfertig" in r.text       # auch «[ende]» mitten in der Ausgabe
    assert "192.0.2.21 aktion cache-leeren" in calls.read_text() and json.loads(remote.read_text())["ran"] == ["cache-leeren"]
    assert audits(1) == [("app_custom", "admin", 1, "Muster-Anwendung – Zwischenspeicher leeren (cache-leeren): Rückgabe 0")]
    r = admin.post(url("kaputt"), data={"csrf": admin.csrf})
    assert "Der Befehl meldet einen Fehler (Rückgabe 1)." in r.text and "Der Befehl hat nichts ausgegeben." in r.text
    assert audits(1) == [("app_custom", "admin", 0, "Muster-Anwendung – Geht schief (kaputt): Rückgabe 1")]
    assert "nach 110 Sekunden abgebrochen" in admin.post(url("lange-sache"), data={"csrf": admin.csrf}).text
    # nicht freigegeben: Die Seite sagt es vorher, und der Server lehnt ab
    assert "zuletzt nicht als freigegeben genannt" in admin.get(url("nicht-da")).text
    r = admin.post(url("nicht-da"), data={"csrf": admin.csrf})
    assert "Die Aktion liess sich nicht auslösen:" in r.text and "Der Server hat diese Aktion nicht freigegeben" in r.text
    assert audits(1)[0][:3] == ("app_custom", "admin", 0) and json.loads(remote.read_text())["ran"] == ["cache-leeren", "kaputt", "lange-sache"]
    assert admin.post(url("cache-leeren"), data={"csrf": "falsch"}).status_code == 400
    assert admin.get("{}/{}/aktion/9999".format(URL, app_id)).status_code == 404
    with pytest.raises(ssh.SshError):       # ein Name, den es als Auftrag gar nicht geben kann, verlässt Maschinist nicht
        appfiles.run_action(entry_of(app_id), "rm -rf /")
    assert "rm -rf" not in calls.read_text()


def test_vorlage_mit_dateien_und_aktionen(admin, clean, remote):      # noqa: F811
    sid = server(admin)
    data = {"csrf": admin.csrf, "action": "save", "name": "Muster", "app_name": "{dienst} ({system})", "unit": "{dienst}", "verify": "1",
            "p_key_0": "dienst", "p_label_0": "Dienst", "files": "/etc/{dienst}/muster.conf\r\n/etc/fest.conf", "actions": "cache-leeren | Zwischenspeicher leeren"}
    base = "/anwendungen/vorlagen"
    for text, fields in (("Den Platzhalter «wer» kennt die Vorlage nicht", {"files": "/etc/{wer}.conf"}), ("geht nicht als Datei", {"files": "etc/{dienst}"}),
                         ("geht nicht als Name einer Aktion", {"actions": "{dienst}"})):
        assert text in admin.post(base + "/neu", data=dict(data, **fields)).text, text
    assert admin.post(base + "/neu", data=data, follow_redirects=False).status_code == 303
    with db.get() as conn:
        made = apptemplates.own(conn)[0]
    assert made["files"] == ["/etc/{dienst}/muster.conf", "/etc/fest.conf"] and made["actions"] == [{"name": "cache-leeren", "label": "Zwischenspeicher leeren"}]
    form = admin.get("{}/{}/bearbeiten".format(base, made["ref"])).text
    assert "/etc/{dienst}/muster.conf\n/etc/fest.conf</textarea>" in form and "cache-leeren | Zwischenspeicher leeren</textarea>" in form
    shown = admin.get("{}/{}/anwenden".format(base, made["ref"])).text
    assert "/etc/{dienst}/muster.conf" in shown and "Zwischenspeicher leeren" in shown
    r = admin.post("{}/{}/anwenden".format(base, made["ref"]), data={"csrf": admin.csrf, "system_id": str(sid), "p_dienst": "muster-app"}, follow_redirects=False)
    app_id = int(r.headers["location"].rsplit("/", 1)[1])
    with db.get() as conn:
        assert [f["path"] for f in apps.files(conn, app_id)] == ["/etc/fest.conf", APP_CONF]
        assert [(a["name"], a["label"]) for a in apps.actions(conn, app_id)] == [("cache-leeren", "Zwischenspeicher leeren")]
    # was eingesetzt ist, wird geprüft wie von Hand
    r = admin.post("{}/{}/anwenden".format(base, made["ref"]), data={"csrf": admin.csrf, "system_id": str(sid), "name": "Zweite", "p_dienst": "a/../b"})
    assert r.status_code == 400 and "endet auf .service" in r.text
    # als Datei: Fassung 2 mit Dateien und Aktionen; eine Vorlage ohne sie bleibt Fassung 1
    body = json.loads(admin.get("{}/{}/datei".format(base, made["ref"])).content)
    assert body["maschinist_vorlage"] == 2 and body["files"] == made["files"] and body["actions"] == made["actions"]
    assert json.loads(admin.get(base + "/m-nginx/datei").content)["maschinist_vorlage"] == 1
    r = admin.post(base + "/einlesen", data={"csrf": admin.csrf}, files={"datei": ("v.json", json.dumps(body).encode(), "application/json")}, follow_redirects=True)
    assert "«Muster (2)» ist eingelesen" in r.text
    with db.get() as conn:
        copy = next(t for t in apptemplates.own(conn) if t["name"] == "Muster (2)")
    assert copy["files"] == made["files"] and copy["actions"] == made["actions"]
    bad = dict(body, files=["/etc/../shadow"])
    assert "geht nicht als Datei" in admin.post(base + "/einlesen", data={"csrf": admin.csrf}, files={"datei": ("v.json", json.dumps(bad).encode(), "application/json")},
                                                follow_redirects=True).text
    # aus einer Anwendung: Dateien und Aktionen gehen in den Entwurf
    form = admin.get("{}/neu?aus={}".format(base, app_id)).text
    assert "/etc/fest.conf\n{}</textarea>".format(APP_CONF) in form and "cache-leeren | Zwischenspeicher leeren</textarea>" in form


@pytest.mark.parametrize("path,good", [
    ("/etc/muster.conf", True), ("/srv/app/shared/config/.env", True), ("/etc/a_b@c+d,e-f.conf", True), ("/a", True),
    ("", False), ("/", False), ("etc/a", False), ("/etc/a b", False), ("/etc/../a", False), ("/etc/./a", False), ("/etc/a/..", False),
    ("/etc/a/", False), ("/etc//a", False), ("/etc/a;id", False), ("/etc/a$(id)", False), ("/etc/ä", False), ("/etc/a\n/etc/b", False), ("/..a/b", True)])
def test_name_einer_datei(path, good):
    """Dieselbe Regel wie in den Programmen auf dem Server: ein ganzer Pfad ohne Leerzeichen, ohne «.» und «..» als Teil."""
    assert bool(ssh.FILE.fullmatch(path)) == good
    assert bool(ssh.VERBS["datei"].fullmatch("lesen " + path)) == good
    assert bool(ssh.VERBS["datei"].fullmatch("schreiben {} {}".format(path, "a" * 64))) == good


def test_freigaben_lesen_und_vergleichen():
    text = ("maschinist-lesen 9 freigaben\n[listen]\ndateien=ok\naktionen=unsicher\n[dateien]\n/etc/a.conf\nkein pfad\n/etc/b.conf\n[aktionen]\n"
            "cache-leeren=/usr/bin/tool --x=1 --y\nGross=/bin/false\nohne-befehl\n[ende]\n")
    assert apps.parse_releases(text) == {"lists": {"dateien": "ok", "aktionen": "unsicher"}, "files": ["/etc/a.conf", "/etc/b.conf"],
                                         "actions": {"cache-leeren": "/usr/bin/tool --x=1 --y"}}
    for bad in ("", "maschinist-lesen 9 lesen\n[ende]\n", "maschinist-lesen 9 freigaben\n[listen]\n"):
        with pytest.raises(ssh.SshError):
            apps.parse_releases(bad)
    assert appfiles.diff("a\nb\nc\n", "a\nB\nc\nd\n", "/etc/x")[2:] == [("hunk", "@@ -1,3 +1,4 @@"), ("same", " a"), ("del", "-b"), ("add", "+B"), ("same", " c"), ("add", "+d")]
    assert appfiles.diff("a\n", "a\n", "/etc/x") == [] and appfiles.diff("a\n", "a", "/etc/x") == [("hunk", "@@ Zeilenende am Schluss @@")]
    assert appfiles.line_ends("a\r\nb\r\n", "x\ny\n") == "a\nb\n" and appfiles.line_ends("a\r\nb\r\n", "x\r\ny\r\n") == "a\r\nb\r\n"
    assert appfiles.as_text(b"gr\xc3\xb6sse") == "grösse" and appfiles.as_text(b"\xff\xfe") is None and appfiles.as_text(b"a\x00b") is None


def test_hoechstens_dreissig_fassungen(admin, clean):
    sid = add_system(admin, "Kiste", "192.0.2.50")
    app_id = make(admin, "Probe", sid, unit=APP_UNIT, files=APP_CONF)
    fid = file_id(app_id)
    with db.get() as conn:
        for n in range(appfiles.KEEP + 5):
            appfiles.remember(conn, fid, "fassung {}\n".format(n), "written", "admin")
        assert appfiles.remember(conn, fid, "fassung {}\n".format(appfiles.KEEP + 4), "found") == appfiles.versions(conn, fid)[0]["id"]     # dieselbe noch einmal
        kept = appfiles.versions(conn, fid)
        assert len(kept) == appfiles.KEEP and appfiles.version_text(conn, fid, kept[-1]["id"]) == "fassung 5\n"
        assert appfiles.version_text(conn, fid, digest=kept[0]["sha256"]) == "fassung {}\n".format(appfiles.KEEP + 4)
        assert appfiles.version_text(conn, fid, 999999) is None and appfiles.version_text(conn, fid, digest="0" * 64) is None


def test_schritt_15_mit_vorhandenen_zeilen(tmp_path, monkeypatch):
    """Schritt 15 ergänzt die Vorlagen um Dateien und Aktionen – geprüft über db.init an einer Datenbank auf dem Stand von
    Schritt 14, in der schon eine Vorlage und eine Anwendung stehen."""
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "alt.db")
    with monkeypatch.context() as patch:
        patch.setattr(db, "MIGRATIONS", db.MIGRATIONS[:14])
        db.init()
    with db.get() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 14
        conn.execute("INSERT INTO systems (id, name) VALUES (1, 'Altbestand')")
        conn.execute("INSERT INTO apps (id, system_id, name, unit) VALUES (1, 1, 'Alt', 'alt.service')")
        conn.execute("INSERT INTO app_templates (name, unit, params) VALUES ('Alt', '{dienst}', ?)", (json.dumps([{"key": "dienst", "label": "Dienst", "default": "", "hint": ""}]),))
    db.init()
    with db.get() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == len(db.MIGRATIONS) >= 15
        old = apptemplates.own(conn)[0]
        assert (old["name"], old["files"], old["actions"], old["params"][0]["key"]) == ("Alt", [], [], "dienst")
        assert apps.files(conn, 1) == [] and apps.actions(conn, 1) == [] and apps.releases(conn, 1)["checked_at"] is None
        assert re.fullmatch(r"[0-9a-f]{64}", appfiles.sha256(b""))
