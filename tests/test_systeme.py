"""Etappe E1: Systeme, Gruppen und Zugänge."""
import re

import pytest

from app import db, systems, vault

URL = "/admin/systeme"
SECRET = "bmc-Geheim 123!"


def add_system(admin, name, address="", **more):
    r = admin.post(URL + "/neu", data=dict(more, csrf=admin.csrf, action="save", name=name, address=address), follow_redirects=False)
    assert r.status_code == 303, r.text
    return int(r.headers["location"].rsplit("/", 1)[1])


def add_bmc(admin, system_id, address="192.0.2.7", username="maschinist", secret=SECRET, **more):
    return admin.post("{}/{}".format(URL, system_id), data=dict(
        more, csrf=admin.csrf, action="access_save", kind="bmc", address=address, username=username, secret=secret))


def group_id(name):
    with db.get() as conn:
        return conn.execute("SELECT id FROM system_groups WHERE name=?", (name,)).fetchone()[0]


def test_system_anlegen_aendern_loeschen(admin, clean):
    assert "Noch kein System erfasst" in admin.get(URL).text
    assert "Noch ist kein System erfasst" in admin.get("/").text
    sid = add_system(admin, "  Speicher   eins ", "NAS.Beispiel.Lan", tags="lager, Test ,lager;  backup", note="im Keller")
    with db.get() as conn:
        row = systems.system(conn, sid)
    assert (row["name"], row["address"], row["tags"], row["note"]) == ("Speicher eins", "nas.beispiel.lan", "lager, Test, backup", "im Keller")
    html = admin.get(URL).text
    assert "Speicher eins" in html and "nas.beispiel.lan" in html and "kein Zugang" in html and "Ohne Gruppe" in html
    assert "Noch ist kein System erfasst" not in admin.get("/").text

    def save(**kw):
        data = {"csrf": admin.csrf, "action": "save", "name": "Speicher eins", "address": "nas.beispiel.lan"}
        data.update(kw)
        return admin.post("{}/{}".format(URL, sid), data=data)

    assert "ist gespeichert" in save(address="2001:DB8::1").text
    with db.get() as conn:
        assert systems.system(conn, sid)["address"] == "2001:db8::1"
    for bad in ("-oProxyCommand=x", "zwei worte", "a/b", "rechner;rm"):
        r = save(address=bad)
        assert r.status_code == 400 and "Adresse ist ungültig" in r.text and 'value="{}"'.format(bad) in r.text     # Eingabe bleibt stehen
    assert "höchstens 60 Zeichen" in save(name="").text and "höchstens 60 Zeichen" in save(name="x" * 61).text
    add_system(admin, "Zweites")
    assert "gibt es schon" in save(name="ZWEITES").text
    r = admin.post(URL + "/neu", data={"csrf": admin.csrf, "action": "save", "name": "speicher EINS"})
    assert r.status_code == 400 and "gibt es schon" in r.text

    add_bmc(admin, sid)
    r = admin.post("{}/{}".format(URL, sid), data={"csrf": admin.csrf, "action": "delete"})
    assert "ist gelöscht" in r.text and "Speicher eins" not in admin.get(URL).text.replace("«Speicher eins»", "")
    with db.get() as conn:
        assert conn.execute("SELECT COUNT(*) FROM accesses WHERE system_id=?", (sid,)).fetchone()[0] == 0
    assert admin.get("{}/{}".format(URL, sid)).status_code == 404


def test_gruppen(admin, clean):
    def group(action, **kw):
        return admin.post(URL, data=dict(kw, csrf=admin.csrf, action=action))

    assert "Die Gruppe ist angelegt" in group("group_add", name="Keller").text
    assert "gibt es schon" in group("group_add", name="keller").text
    assert "höchstens 60 Zeichen" in group("group_add", name="   ").text
    gid = group_id("Keller")
    sid = add_system(admin, "Rechner A", group_id=str(gid))
    html = admin.get(URL).text
    assert re.search(r"<h2>Keller</h2>.*Rechner A", html, re.S) and "Systeme: 1" in html
    group("group_add", name="Büro")
    assert "In dieser Gruppe ist noch kein System" in admin.get(URL).text
    assert "gibt es schon" in group("group_rename", group_id=gid, name="büro").text
    assert "ist gespeichert" in group("group_rename", group_id=gid, name="Serverraum").text
    assert "<h2>Serverraum</h2>" in admin.get(URL).text
    assert group("group_rename", group_id=99999, name="x").status_code == 404
    assert group("quatsch", group_id=gid).status_code == 400
    assert "ist gelöscht" in group("group_delete", group_id=gid).text
    with db.get() as conn:
        assert systems.system(conn, sid)["group_id"] is None                     # das System bleibt, ohne Gruppe


def test_zugang_zum_bmc(admin, clean):
    sid = add_system(admin, "Server 1", "server1.beispiel.lan")
    page = admin.get("{}/{}".format(URL, sid)).text
    assert "nicht eingetragen" in page and 'name="secret" maxlength="20" autocomplete="new-password" required' in page
    assert "braucht ein Passwort" in add_bmc(admin, sid, secret="").text
    assert "braucht eine Adresse" in add_bmc(admin, sid, address="").text
    assert "Adresse ist ungültig" in add_bmc(admin, sid, address="-x").text
    assert "1 bis 16 Zeichen" in add_bmc(admin, sid, username="x" * 17).text
    assert "1 bis 16 Zeichen" in add_bmc(admin, sid, username="mit leer").text
    assert "höchstens 20 Zeichen" in add_bmc(admin, sid, secret="x" * 21).text
    assert "höchstens 20 Zeichen" in add_bmc(admin, sid, secret="pässwort").text
    assert "Zahl von 1 bis 65535" in add_bmc(admin, sid, port="70000").text
    with db.get() as conn:
        assert systems.accesses(conn, sid) == {}

    r = add_bmc(admin, sid, address="192.0.2.7")
    assert "Der Zugang ist gespeichert" in r.text and "eingetragen" in r.text
    # das Passwort steht nirgends lesbar: nicht auf der Seite, nicht in der Datenbank
    assert SECRET not in r.text and "leer lassen, um es zu behalten" in r.text
    with db.get() as conn:
        row = dict(conn.execute("SELECT * FROM accesses WHERE system_id=?", (sid,)).fetchone())
        assert row["secret"].startswith("v1:") and SECRET not in row["secret"]
        assert (row["address"], row["port"], row["username"]) == ("192.0.2.7", 623, "maschinist")
        assert systems.secret_of(conn, sid, "bmc") == SECRET
        assert systems.accesses(conn, sid)["bmc"]["has_secret"] and "secret" not in systems.accesses(conn, sid)["bmc"]
    assert "BMC (IPMI)" in admin.get(URL).text and "kein Zugang" not in admin.get(URL).text

    # ohne neues Passwort bleibt das alte; mit neuem gilt das neue
    assert "ist gespeichert" in add_bmc(admin, sid, address="192.0.2.8", username="betrieb", secret="", port="6230").text
    with db.get() as conn:
        assert systems.secret_of(conn, sid, "bmc") == SECRET
        assert systems.accesses(conn, sid)["bmc"]["port"] == 6230
    assert "ist gespeichert" in add_bmc(admin, sid, privilege="USER").text
    with db.get() as conn:
        assert systems.accesses(conn, sid)["bmc"]["opts"] == {"privilege": "USER"}
    add_bmc(admin, sid, secret="ganz neu", privilege="Root")                    # Unbekanntes wird nicht gespeichert
    with db.get() as conn:
        assert systems.accesses(conn, sid)["bmc"]["opts"] == {}
    with db.get() as conn:
        assert systems.secret_of(conn, sid, "bmc") == "ganz neu"
    # der verschlüsselte Wert gehört zu diesem System: an ein anderes gehängt, lässt er sich nicht lesen
    other = add_system(admin, "Server 2")
    with db.get() as conn:
        conn.execute("INSERT INTO accesses (system_id, kind, address, username, secret) SELECT ?, kind, address, username, secret "
                     "FROM accesses WHERE system_id=?", (other, sid))
        with pytest.raises(vault.VaultError):
            systems.secret_of(conn, other, "bmc")

    assert admin.post("{}/{}".format(URL, sid), data={"csrf": admin.csrf, "action": "access_save", "kind": "telnet"}).text.count("gibt es nicht")
    r = admin.post("{}/{}".format(URL, sid), data={"csrf": admin.csrf, "action": "access_delete", "kind": "bmc"})
    assert "Der Zugang ist gelöscht" in r.text and "nicht eingetragen" in r.text
    assert admin.post("{}/{}".format(URL, sid), data={"csrf": admin.csrf, "action": "quatsch"}).status_code == 400


def test_nur_administratoren(admin, anon, make_user, clean):
    sid = add_system(admin, "Geschützt")
    user = make_user("ohnerecht", {"ipmi": 2, "systeme": 2, "anwendungen": 2})
    for path in (URL, URL + "/neu", "{}/{}".format(URL, sid), "/admin/protokoll", "/admin/auftraege", "/admin/auftraege/1"):
        assert user.get(path).status_code == 403, path
        assert anon.get(path, follow_redirects=False).status_code == 303, path
    for path, data in ((URL, {"action": "group_add", "name": "x"}), (URL + "/neu", {"name": "x"}),
                       ("{}/{}".format(URL, sid), {"action": "delete"})):
        assert user.post(path, data=dict(data, csrf=user.csrf)).status_code == 403
        assert admin.post(path, data=data).status_code == 400                    # ohne Token
    html = user.get("/").text
    assert "Systeme und Zugänge" not in html and "Noch ist kein System" not in html and "Sicherung" not in html
    with db.get() as conn:
        assert systems.system(conn, sid)
