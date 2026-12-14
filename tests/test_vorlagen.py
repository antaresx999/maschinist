"""Etappe E12: Vorlagen für Anwendungen – anlegen, mit Parametern anwenden, aus einer Anwendung speichern, als Datei
aus- und einlesen; dazu die mitgelieferten. Die Adressen gehören zu einem kleinen Web-Dienst auf diesem Rechner."""
import json

import pytest

from app import apps, apptemplates, db, i18n, ssh

from .test_anwendungen import audits, entry_of, make, site      # noqa: F401 (site ist eine Fixture)
from .test_hosts import add_ssh
from .test_systeme import add_system

URL = "/anwendungen/vorlagen"


def save(admin, expect=303, ref=None, params=(), **fields):
    data = {"csrf": admin.csrf, "action": "save", "name": "Web", "verify": "1"}
    data.update(fields)
    for i, (key, label, default, hint) in enumerate(params):
        data.update({"p_key_{}".format(i): key, "p_label_{}".format(i): label, "p_default_{}".format(i): default, "p_hint_{}".format(i): hint})
    r = admin.post("{}/{}".format(URL, ref + "/bearbeiten" if ref else "neu"), data=data, follow_redirects=False)
    assert r.status_code == expect, r.text[-700:]
    return r


def template(name):
    with db.get() as conn:
        row = conn.execute("SELECT id FROM app_templates WHERE name=?", (name,)).fetchone()
        return apptemplates.get(conn, row[0]) if row else None


def use(admin, ref, sid, expect=303, **fields):
    r = admin.post("{}/{}/anwenden".format(URL, ref), data=dict(fields, csrf=admin.csrf, system_id=str(sid)), follow_redirects=False)
    assert r.status_code == expect, r.text[-700:]
    return int(r.headers["location"].rsplit("/", 1)[1]) if expect == 303 else r


def upload(admin, raw, name="vorlage.json"):
    return admin.post(URL + "/einlesen", data={"csrf": admin.csrf}, files={"datei": (name, raw, "application/json")}, follow_redirects=True)


def test_mitgelieferte(admin, clean):
    """Jede mitgelieferte Vorlage ist in allen vier Sprachen gültig und ergibt mit ihren Vorgaben eine Anwendung."""
    german = apptemplates.shipped("de")
    assert len(german) >= 6 and len({e["ref"] for e in german}) == len(german)
    for lang in i18n.LANGS:
        entries = apptemplates.shipped(lang)
        assert [e["ref"] for e in sorted(entries, key=lambda e: e["ref"])] == sorted(e["ref"] for e in german)
        for entry in entries:
            assert entry["name"] and entry["description"] and entry["shipped"] and entry["id"] is None, (lang, entry["ref"])
            assert all(p["label"] for p in entry["params"]), (lang, entry["ref"])
    names = {lang: {e["ref"]: e["name"] for e in apptemplates.shipped(lang)} for lang in i18n.LANGS}
    assert names["de"]["m-dienst"] != names["en"]["m-dienst"] and names["fr"]["m-nginx"] == "Serveur web nginx"
    sid = add_system(admin, "Kiste", "192.0.2.50")
    with db.get() as conn:
        for entry in german:
            form = {"system_id": sid}
            form.update({"p_" + p["key"]: p["default"] or ("muster" if entry["ref"] == "m-webdienst" else "probe") for p in entry["params"]})
            made = apps.get(conn, apptemplates.apply(conn, entry, form))
            assert made["system_name"] == "Kiste" and "{" not in made["name"] + made["unit"] + made["url"], entry["ref"]
            assert not made["unit"] or ssh.UNIT.fullmatch(made["unit"]), entry["ref"]
            assert not made["url"] or apps.URL.fullmatch(made["url"]), entry["ref"]
        made = {r["name"]: (r["unit"], r["url"]) for r in db.all_(conn, "SELECT name, unit, url FROM apps")}
    assert made["nginx (Kiste)"] == ("nginx.service", "http://192.0.2.50:80/")
    assert made["PostgreSQL (Kiste)"] == ("postgresql@17-main.service", "")
    assert made["muster (Kiste)"] == ("muster.service", "http://192.0.2.50:8080/healthz")
    page = admin.get(URL).text
    assert "Mitgelieferte Vorlagen" in page and "Webserver nginx" in page and "Noch keine eigene Vorlage" in page
    assert 'href="{}/m-nginx/anwenden"'.format(URL) in page and 'href="{}/neu?von=m-nginx"'.format(URL) in page
    # mitgelieferte lassen sich nicht ändern, wohl aber kopieren
    assert admin.get(URL + "/m-nginx/bearbeiten").status_code == 404
    assert admin.post(URL + "/m-nginx/bearbeiten", data={"csrf": admin.csrf, "action": "delete"}).status_code == 404
    copy = admin.get(URL + "/neu?von=m-nginx").text
    assert 'value="Webserver nginx"' in copy and 'value="http://{adresse}:{port}/"' in copy and 'name="p_key_0" maxlength="24" value="port"' in copy
    assert admin.get(URL + "/m-gibt-es-nicht/anwenden").status_code == 404 and admin.get(URL + "/x/anwenden").status_code == 404


def test_anlegen_und_aendern(admin, clean, make_user):
    port = ("port", "Port", "8080", "Der Port der Anwendung.")
    for text, fields, params in (
            ("braucht einen Namen", {"name": " ", "unit": "a.service"}, ()),
            ("einen Dienst, eine Adresse oder beides", {}, ()),
            ("Den Platzhalter «port» kennt die Vorlage nicht", {"url": "http://{adresse}:{port}/"}, ()),
            ("Den Platzhalter «» kennt die Vorlage nicht", {"unit": "a{}.service"}, ()),
            ("Den Platzhalter «wer» kennt die Vorlage nicht", {"unit": "a.service", "app_name": "Web {wer}"}, (port,)),
            ("«Port» geht nicht als Schlüssel", {"unit": "a.service"}, (("Port", "", "", ""),)),
            ("«adresse» geht nicht als Schlüssel", {"unit": "a.service"}, (("adresse", "", "", ""),)),
            ("«port» geht nicht als Schlüssel", {"unit": "a.service"}, (port, port)),
            ("endet auf .service", {"unit": "a.timer"}, ()),
            ("endet auf .service", {"unit": "{dienst};x.service"}, (("dienst", "", "", ""),)),
            ("enthält Leerzeichen", {"unit": "a b.service"}, ()),
            ("beginnt mit http:// oder https://", {"url": "ftp://{adresse}/"}, ())):
        assert text in save(admin, expect=400, params=params, **fields).text, text
    assert template("Web") is None
    save(admin, description="Ein Webdienst", app_name="Web {system}", unit="web@{instanz}", url="https://{adresse}:{port}/ok", expect_text='{"status":"ok"}',
         note="Notiz", params=(port, ("instanz", "", "eins", "")))
    made = template("Web")
    assert (made["app_name"], made["unit"], made["url"], made["expect_text"], made["verify"], made["note"]) == (
        "Web {system}", "web@{instanz}", "https://{adresse}:{port}/ok", '{"status":"ok"}', True, "Notiz")       # der erwartete Text darf Klammern haben
    assert made["params"] == [{"key": "port", "label": "Port", "default": "8080", "hint": "Der Port der Anwendung."},
                              {"key": "instanz", "label": "instanz", "default": "eins", "hint": ""}]
    assert audits(1) == [("template_saved", "admin", 1, "Web")]
    assert "gibt es schon" in save(admin, expect=400, name="web", unit="a.service").text
    page = admin.get(URL).text
    assert "Eigene Vorlagen" in page and "Ein Webdienst" in page and "Noch keine eigene Vorlage" not in page
    ref = made["ref"]
    form = admin.get("{}/{}/bearbeiten".format(URL, ref)).text
    assert 'name="p_key_1" maxlength="24" value="instanz"' in form and form.count('name="p_key_') == 5      # zwei vorhandene, drei leere
    # ändern: ein Parameter fällt weg, wenn sein Schlüssel leer ist – dann darf ihn aber auch nichts mehr verwenden
    assert "Den Platzhalter «instanz» kennt die Vorlage nicht" in save(admin, expect=400, ref=ref, name="Web 2", unit="web@{instanz}", params=(port,)).text
    save(admin, ref=ref, name="Web 2", unit="web.service", url="http://{adresse}:{port}/", verify="", params=(port,))
    changed = template("Web 2")
    assert changed["id"] == made["id"] and changed["verify"] is False and [p["key"] for p in changed["params"]] == ["port"] and template("Web") is None
    # Rechte: Vorlagen sind Sache der Administratoren
    for client in (make_user("vorlagenschreiberin", {"anwendungen": 2}), make_user("vorlagenleserin", {"anwendungen": 1})):
        assert 'href="/anwendungen/vorlagen"' not in client.get("/anwendungen").text
        for path in ("", "/neu", "/{}/bearbeiten".format(ref), "/{}/anwenden".format(ref), "/{}/datei".format(ref), "/m-nginx/anwenden", "/m-nginx/datei"):
            assert client.get(URL + path).status_code == 403, path
        for path in ("/neu", "/einlesen", "/{}/bearbeiten".format(ref), "/{}/anwenden".format(ref)):
            assert client.post(URL + path, data={"csrf": client.csrf, "name": "Fremd", "unit": "a.service", "action": "delete"}).status_code == 403, path
    assert 'href="/anwendungen/vorlagen"' in admin.get("/anwendungen").text and template("Web 2")
    r = admin.post("{}/{}/bearbeiten".format(URL, ref), data={"csrf": admin.csrf, "action": "delete"}, follow_redirects=True)
    assert "«Web 2» ist gelöscht." in r.text and template("Web 2") is None and admin.get("{}/{}/anwenden".format(URL, ref)).status_code == 404
    assert audits(1) == [("template_deleted", "admin", 1, "Web 2")]


def test_anwenden(admin, clean, site):      # noqa: F811
    port = site.rsplit(":", 1)[1]
    here, bare = add_system(admin, "Kiste", "127.0.0.1"), add_system(admin, "Ohne Adresse")
    save(admin, name="Wiki", app_name="Wiki ({system})", unit="{dienst}", url="http://{adresse}:{port}{pfad}", expect_text="Alles gut",
         params=(("dienst", "Dienst", "", ""), ("port", "Port", "8080", "Der Port."), ("pfad", "Pfad", "/ok", "")))
    ref = template("Wiki")["ref"]
    form = admin.get("{}/{}/anwenden?system={}".format(URL, ref, here)).text
    assert "«Wiki» anwenden" in form and "http://{adresse}:{port}{pfad}" in form and 'name="p_port" required maxlength="200" value="8080"' in form
    assert "Der Port." in form and 'value="{}" selected'.format(here) in form and "Wiki ({system})" in form and "enthält keine Befehle" in form
    good = {"p_dienst": "wiki", "p_port": port, "p_pfad": "/ok"}
    for text, sid, fields in (
            ("Wähle das System", 999, good),
            ("«Dienst» fehlt oder ist zu lang", here, dict(good, p_dienst=" ")),
            ("«Port» fehlt oder ist zu lang", here, dict(good, p_port="1" * 201)),
            ("keine Adresse eingetragen", bare, good),
            ("endet auf .service", here, dict(good, p_dienst="wiki.service; reboot")),        # was eingesetzt ist, wird geprüft wie von Hand
            ("endet auf .service", here, dict(good, p_dienst="wiki.timer")),
            ("beginnt mit http:// oder https://", here, dict(good, p_pfad="/ok zwei"))):
        r = use(admin, ref, sid, expect=400, **fields)
        assert text in r.text, text
    assert 'value="wiki.timer"' in use(admin, ref, here, expect=400, **dict(good, p_dienst="wiki.timer")).text      # die Eingaben bleiben stehen
    with db.get() as conn:
        assert conn.execute("SELECT COUNT(*) FROM apps").fetchone()[0] == 0
    app_id = use(admin, ref, here, **good)
    entry = entry_of(app_id)
    assert (entry["name"], entry["unit"], entry["url"], entry["expect_text"], entry["verify"]) == ("Wiki (Kiste)", "wiki.service", site + "/ok", "Alles gut", 1)
    assert entry["http"]["ok"] and entry["http"]["status"] == 200            # nach dem Anlegen gleich geprüft
    assert audits(1) == [("app_saved", "admin", 1, "Wiki (Kiste) (Wiki)")]
    # dieselbe Vorlage noch einmal: der Name ist vergeben – mit eigenem Namen geht es
    assert "gibt es schon" in use(admin, ref, here, expect=400, **good).text
    second = entry_of(use(admin, ref, here, name="  Wiki   zwei ", **dict(good, p_pfad="/kaputt")))
    assert (second["name"], second["url"], second["level"]) == ("Wiki zwei", site + "/kaputt", "critical")
    r = admin.get("/anwendungen/{}".format(app_id)).text
    assert "Als Vorlage speichern" in r and 'href="{}/neu?aus={}"'.format(URL, app_id) in r


def test_adresse_des_systems(admin, clean):
    """Die Adresse des Zugangs über SSH geht der des Systems vor – über sie erreicht Maschinist den Server."""
    plain, both, none = add_system(admin, "Nur System", "192.0.2.60"), add_system(admin, "Beides", "192.0.2.61"), add_system(admin, "Leer")
    add_ssh(admin, both, address="192.0.2.99")
    with db.get() as conn:
        found = [apptemplates.address_of(conn, {"id": sid, "address": address}) for sid, address in ((plain, "192.0.2.60"), (both, "192.0.2.61"), (none, ""))]
    assert found == ["192.0.2.60", "192.0.2.99", ""]


def test_aus_anwendung(admin, clean, site):      # noqa: F811
    port = site.rsplit(":", 1)[1]
    here, there = add_system(admin, "Kiste", "127.0.0.1"), add_system(admin, "Zweite", "localhost")
    app_id = make(admin, "Wiki", here, unit="wiki", url=site + "/ok", expect_text="Alles gut", note="läuft im Keller")
    form = admin.get("{}/neu?aus={}".format(URL, app_id)).text
    assert 'value="Wiki"' in form and 'value="Wiki ({system})"' in form and 'value="wiki.service"' in form
    assert 'value="http://{{adresse}}:{}/ok"'.format(port) in form and "läuft im Keller" in form and "Alles gut" in form
    assert admin.get("{}/neu?aus=999".format(URL)).status_code == 404
    save(admin, name="Wiki", app_name="Wiki ({system})", unit="wiki.service", url="http://{{adresse}}:{}/ok".format(port), expect_text="Alles gut")
    # gibt es den Namen schon, schlägt der Entwurf den nächsten freien vor
    assert 'value="Wiki (2)"' in admin.get("{}/neu?aus={}".format(URL, app_id)).text
    other = entry_of(use(admin, template("Wiki")["ref"], there))
    assert (other["name"], other["system_name"], other["url"], other["unit"]) == ("Wiki (Zweite)", "Zweite", "http://localhost:{}/ok".format(port), "wiki.service")
    assert other["http"]["ok"] and other["level"] == "unknown"         # die Adresse antwortet; den Dienst kann Maschinist dort ohne SSH nicht lesen
    # eine fremde Adresse bleibt, wie sie ist
    outside = make(admin, "Aussen", here, url="https://beispiel.invalid/healthz")
    assert 'value="https://beispiel.invalid/healthz"' in admin.get("{}/neu?aus={}".format(URL, outside)).text


def test_datei(admin, clean):
    save(admin, name="Wiki Größe", description="Ein Webdienst", app_name="Wiki ({system})", unit="wiki.service", url="http://{adresse}:{port}/",
         params=(("port", "Port", "8080", "Der Port."),))
    made = template("Wiki Größe")
    r = admin.get("{}/{}/datei".format(URL, made["ref"]))
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert r.headers["content-disposition"] == 'attachment; filename="vorlage-wiki-groesse.json"'
    body = json.loads(r.content.decode("utf-8"))
    assert body == {"maschinist_vorlage": 1, "name": "Wiki Größe", "description": "Ein Webdienst", "app_name": "Wiki ({system})", "unit": "wiki.service",
                    "url": "http://{adresse}:{port}/", "expect_text": "", "note": "", "verify": True,
                    "params": [{"key": "port", "label": "Port", "default": "8080", "hint": "Der Port."}]}
    # einlesen: der Name ist vergeben – die Vorlage bekommt eine Nummer; danach steht man auf «anwenden» und sieht, was sie anlegt
    page = upload(admin, r.content)
    assert "Die Vorlage «Wiki Größe (2)» ist eingelesen." in page.text and "Was die Vorlage anlegt" in page.text and "http://{adresse}:{port}/" in page.text
    copy = template("Wiki Größe (2)")
    assert {k: copy[k] for k in body if k not in ("maschinist_vorlage", "name")} == {k: body[k] for k in body if k not in ("maschinist_vorlage", "name")}
    assert audits(1) == [("template_imported", "admin", 1, "Wiki Größe (2)")]
    assert "«Wiki Größe (3)» ist eingelesen" in upload(admin, b"\xef\xbb\xbf" + r.content).text         # auch mit Marke am Anfang, wie Windows sie schreibt
    # eine mitgelieferte als Datei: in der Sprache des Benutzers, als gewöhnliche Vorlage wieder einlesbar
    shipped = admin.get(URL + "/m-postgresql/datei")
    assert json.loads(shipped.content)["name"] == "Datenbank PostgreSQL" and json.loads(shipped.content)["params"][0]["label"] == "Hauptversion"
    assert "«Datenbank PostgreSQL» ist eingelesen" in upload(admin, shipped.content).text
    # Texte je Sprache, wie die mitgelieferten sie haben, liest Maschinist in der Sprache des Benutzers
    assert "«Deutsch» ist eingelesen" in upload(admin, json.dumps({"maschinist_vorlage": 1, "name": {"de": "Deutsch", "en": "English"}, "unit": "a.service"}).encode()).text
    count = lambda: len(apptemplates.own(db.connect()))       # noqa: E731
    before = count()
    for text, raw in (("keine Vorlage von Maschinist", b"kein JSON"), ("keine Vorlage von Maschinist", b"[1, 2]"),
                      ("keine Vorlage von Maschinist", json.dumps({"name": "Ohne Marke", "unit": "a.service"}).encode()),
                      ("keine Vorlage von Maschinist", json.dumps({"maschinist_vorlage": True, "name": "X", "unit": "a.service"}).encode()),
                      ("keine Vorlage von Maschinist", json.dumps({"maschinist_vorlage": 1, "name": "X", "unit": "a.service", "params": ["port"]}).encode()),
                      ("neueren Fassung", json.dumps({"maschinist_vorlage": 2, "name": "X", "unit": "a.service"}).encode()),
                      ("zu gross für eine Vorlage", b" " * (apptemplates.FILE_MAX + 1)),
                      ("Wähle zuerst eine Datei", b""),
                      ("höchstens 12 Parameter", json.dumps({"maschinist_vorlage": 1, "name": "X", "unit": "a.service",
                                                             "params": [{"key": "p{}".format(i)} for i in range(13)]}).encode()),
                      ("Den Platzhalter «port» kennt die Vorlage nicht", json.dumps({"maschinist_vorlage": 1, "name": "X", "url": "http://{adresse}:{port}/"}).encode()),
                      ("endet auf .service", json.dumps({"maschinist_vorlage": 1, "name": "X", "unit": "a.service && reboot"}).encode().replace(b" && ", b"&&"))):
        assert text in upload(admin, raw).text, text
    assert count() == before
    assert admin.post(URL + "/einlesen", data={"csrf": admin.csrf}, follow_redirects=True).text.count("Wähle zuerst eine Datei") == 1     # ganz ohne Datei
    assert admin.post(URL + "/einlesen", data={"csrf": "falsch"}, files={"datei": ("x.json", r.content, "application/json")}).status_code == 400


@pytest.mark.parametrize("pattern,values,result", [
    ("a{x}b{y}", {"x": "1", "y": "2"}, "a1b2"), ("ohne", {}, "ohne"), ("{x}{x}", {"x": "{y}"}, "{y}{y}"), ("", {"x": "1"}, "")])
def test_einsetzen(pattern, values, result):
    assert apptemplates.fill(pattern, values) == result        # eingesetzte Werte werden nicht noch einmal eingesetzt


def test_einsetzen_ohne_wert():
    with pytest.raises(apptemplates.Invalid):
        apptemplates.fill("{fehlt}", {})
