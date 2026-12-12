"""Etappe E1: Protokoll der Eingriffe."""
import sqlite3

import pytest
from fastapi.testclient import TestClient

from app import audit, db
from app.main import app

from .conftest import ADMIN, GERMAN, login, user_id
from .test_systeme import SECRET, add_bmc, add_system

URL = "/admin/protokoll"


def last(action=None):
    with db.get() as conn:
        sql = "SELECT * FROM audit" + (" WHERE action=?" if action else "") + " ORDER BY id DESC LIMIT 1"
        return dict(conn.execute(sql, (action,) if action else ()).fetchone())


def test_anmeldungen_stehen_im_protokoll(anon):
    login(anon, "admin", "falsch")
    row = last()
    assert (row["action"], row["username"], row["ok"], row["user_id"]) == ("login_failed", "admin", 0, None) and row["ip"]
    login(anon, "gibt-es-nicht-" + "x" * 80, "falsch")
    assert len(last()["username"]) == 40                                           # gekürzt, was jemand ins Feld tippt
    login(anon, *ADMIN)
    row = last()
    assert (row["action"], row["username"], row["ok"]) == ("login", "admin", 1) and row["user_id"]


def test_eingriffe_an_systemen(admin, clean):
    sid = add_system(admin, "Protokollserver", "proto.beispiel.lan")
    row = last()
    assert (row["action"], row["system_id"], row["system_name"], row["username"], row["detail"]) == \
        ("system_created", sid, "Protokollserver", "admin", "proto.beispiel.lan")
    add_bmc(admin, sid)
    row = last()
    assert row["action"] == "access_saved" and row["detail"] == "bmc maschinist@192.0.2.7"
    with db.get() as conn:                                                          # das Passwort steht nirgends im Protokoll
        assert not conn.execute("SELECT 1 FROM audit WHERE detail LIKE ?", ("%" + SECRET + "%",)).fetchone()
    add_bmc(admin, sid, secret="")                                                  # misslungen: kein Eintrag
    admin.post("/admin/systeme/{}".format(sid), data={"csrf": admin.csrf, "action": "access_delete", "kind": "bmc"})
    assert last()["action"] == "access_deleted"
    admin.post("/admin/systeme", data={"csrf": admin.csrf, "action": "group_add", "name": "Protokollgruppe"})
    assert (last()["action"], last()["detail"]) == ("group_created", "Protokollgruppe")
    admin.post("/admin/systeme/{}".format(sid), data={"csrf": admin.csrf, "action": "delete"})
    row = last()
    assert (row["action"], row["system_name"]) == ("system_deleted", "Protokollserver")   # der Name bleibt, das System nicht

    html = admin.get(URL).text
    for text in ("System angelegt", "Zugang gespeichert", "Zugang gelöscht", "System gelöscht", "Protokollserver", "gelungen"):
        assert text in html
    only = admin.get(URL + "?aktion=access_saved&system={}".format(sid)).text
    assert "Zugang gespeichert</td>" in only and "System angelegt</td>" not in only
    assert "Keine Einträge" in admin.get(URL + "?benutzer=kein-solcher-name").text
    assert "System angelegt</td>" in admin.get(URL + "?aktion=quatsch&benutzer=ADMIN").text    # Unbekanntes filtert nicht


def test_benutzerverwaltung_steht_im_protokoll(admin, make_user):
    c = make_user("protokolliert", {"ipmi": 1})
    assert (last()["action"], last()["detail"]) == ("login", "") and last("user_created")["detail"] == "protokolliert (user)"
    uid = user_id(admin, "protokolliert")
    url = "/admin/benutzer/{}".format(uid)
    admin.post(url, data={"csrf": admin.csrf, "action": "save", "role": "user", "active": "1", "right_systeme": "2"})
    assert last()["detail"] == "protokolliert (user): systeme=2"
    admin.post(url, data={"csrf": admin.csrf, "action": "save", "role": "user", "right_systeme": "2"})
    assert "gesperrt" in last()["detail"]
    admin.post(url, data={"csrf": admin.csrf, "action": "password", "password": "neues-passwort-99"})
    assert (last()["action"], last()["detail"]) == ("user_password", "protokolliert")
    assert "neues-passwort-99" not in admin.get(URL).text
    admin.post(url, data={"csrf": admin.csrf, "action": "delete"})
    assert (last()["action"], last()["username"]) == ("user_deleted", "admin")
    assert c.get("/", follow_redirects=False).status_code == 303
    c2 = TestClient(app, headers=GERMAN)
    login(c2, *ADMIN)
    c2.post("/konto", data={"csrf": c2.csrf, "action": "password", "current": ADMIN[1], "password": ADMIN[1], "repeat": ADMIN[1]})
    assert last()["action"] == "password_changed"


def test_protokoll_ist_unveraenderlich_und_blaettert(admin):
    with db.get() as conn:
        for n in range(audit.PAGE + 20):
            audit.record(conn, "login", who="blaettern", detail="Zeile {}".format(n))
    first = admin.get(URL + "?benutzer=blaettern").text
    assert first.count("<td class=\"nowrap\">") == audit.PAGE and "Ältere" in first and "Neuere" not in first
    second = admin.get(URL + "?benutzer=blaettern&seite=2").text
    assert second.count("<td class=\"nowrap\">") == 20 and "Neuere" in second and "Ältere" not in second
    assert "Zeile 0<" in second and "Zeile 0<" not in first
    for sql in ("DELETE FROM audit", "UPDATE audit SET detail='gefälscht'", "UPDATE audit SET ok=1 WHERE ok=0"):
        with pytest.raises(sqlite3.DatabaseError):
            with db.get() as conn:
                conn.execute(sql)
    with pytest.raises(AssertionError):
        with db.get() as conn:
            audit.record(conn, "erfunden")
