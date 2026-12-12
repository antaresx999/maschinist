"""Etappe E0: zweiter Faktor bei der Anmeldung – Einmalcodes, Wiederherstellungscodes, Zurücksetzen, Notfall."""
import base64
import re
import time

from fastapi.testclient import TestClient

from app import db, rescue, routes, totp
from app.main import app

from .conftest import GERMAN, csrf_of, login

PASSWORD = "benutzer-passwort"


def account(name):
    with db.get() as conn:
        return db.one(conn, "SELECT * FROM users WHERE username=?", (name,))


def now_step():
    return int(time.time() // totp.PERIOD)


def fresh_code(name):
    """Ein Code, der gilt und noch nie gegolten hat: der des nächsten Zeitschritts (die Uhr darf einen Schritt vorgehen)."""
    row = account(name)
    return totp.code_at(row["totp_secret"], max(now_step(), row["totp_step"]) + 1)


def enable(c, name):
    """Richtet den zweiten Faktor über die Seiten ein und gibt die Wiederherstellungscodes zurück."""
    r = c.post("/konto", data={"csrf": c.csrf, "action": "totp_start", "current": PASSWORD}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/konto/zweiter-faktor"
    secret = account(name)["totp_secret"]
    r = c.post("/konto/zweiter-faktor", data={"csrf": c.csrf, "code": totp.code_at(secret, now_step())})
    assert r.status_code == 200 and "Der zweite Faktor ist eingeschaltet" in r.text
    return re.findall(r"<li>([a-z0-9]{5}-[a-z0-9]{5})</li>", r.text)


def password_step(name, password=PASSWORD):
    c = TestClient(app, headers=GERMAN)
    r = login(c, name, password)
    return c, r


def code_step(c, code):
    return c.post("/login/code", data={"csrf": csrf_of(c, "/login/code"), "code": code}, follow_redirects=False)


def test_codes_nach_der_norm():
    secret = base64.b32encode(b"12345678901234567890").decode()          # Prüfwerte aus RFC 6238, Anhang B
    assert [totp.code_at(secret, t // 30) for t in (59, 1111111109, 1234567890, 2000000000)] == ["287082", "081804", "005924", "279037"]
    assert totp.verify(secret, "287082", now=59) == 1 and totp.verify(secret, " 287 082 ", now=59) == 1
    assert totp.verify(secret, "287082", now=59 + 30) == 1 and totp.verify(secret, "287082", now=59 - 30) == 1    # ein Schritt Spielraum
    assert totp.verify(secret, "287082", now=0) == 1                 # am Anfang der Zeit gibt es keinen Schritt davor
    assert totp.verify(secret, "287082", now=59 + 61) is None and totp.verify(secret, "287082", last_step=1, now=59) is None
    for bad in ("", "28708", "2870820", "abcdef", None):
        assert totp.verify(secret, bad, now=59) is None
    assert totp.verify("", "287082", now=59) is None
    assert totp.uri(secret, "anna müller", "Maschinist Büro").startswith("otpauth://totp/Maschinist%20B%C3%BCro:anna%20m%C3%BCller?secret=" + secret)
    assert totp.qr_data_uri("otpauth://totp/x").startswith("data:image/svg+xml")
    codes = totp.new_recovery_codes()
    assert len(set(codes)) == 10 and all(re.fullmatch(r"[a-z2-9]{5}-[a-z2-9]{5}", c) for c in codes)
    assert totp.recovery_hash("ABCDE-fghjk") == totp.recovery_hash(" abcde fghjk ") != totp.recovery_hash("abcde-fghjx")
    assert totp.grouped("ABCDEFGHIJ") == "ABCD EFGH IJ"


def test_einrichten_und_anmelden(admin, make_user, monkeypatch):
    c = make_user("zoe")
    page = c.get("/konto").text
    assert "Zweiter Faktor" in page and "ausgeschaltet" in page and "Einrichtung fortsetzen" not in page
    assert c.get("/konto/zweiter-faktor", follow_redirects=False).headers["location"] == "/konto"
    # ohne das Passwort geht am zweiten Faktor nichts
    assert "Das bisherige Passwort stimmt nicht" in c.post("/konto", data={"csrf": c.csrf, "action": "totp_start", "current": "falsch"}).text
    assert account("zoe")["totp_secret"] == ""
    r = c.post("/konto", data={"csrf": c.csrf, "action": "totp_start", "current": PASSWORD})
    secret = account("zoe")["totp_secret"]
    assert len(secret) == 32 and "data:image/svg+xml" in r.text and totp.grouped(secret) in r.text and not account("zoe")["totp_on"]
    assert "Einrichtung fortsetzen" in c.get("/konto").text
    # erst ein richtiger Code schaltet ein; bis dahin meldet man sich wie bisher an
    r = c.post("/konto/zweiter-faktor", data={"csrf": c.csrf, "code": "000000" if totp.code_at(secret, now_step()) != "000000" else "111111"})
    assert r.status_code == 400 and "Der Code stimmt nicht" in r.text and not account("zoe")["totp_on"]
    assert password_step("zoe")[1].headers["location"] == "/"
    used = totp.code_at(secret, now_step())
    r = c.post("/konto/zweiter-faktor", data={"csrf": c.csrf, "code": used})
    codes = re.findall(r"<li>([a-z0-9]{5}-[a-z0-9]{5})</li>", r.text)
    assert len(codes) == 10 and "Maschinist zeigt sie kein zweites Mal" in r.text and account("zoe")["totp_on"] == 1
    page = c.get("/konto").text
    assert "eingeschaltet" in page and "Unbenutzte Wiederherstellungscodes: 10" in page and codes[0] not in page

    # Anmeldung: Das Passwort allein genügt nicht mehr
    other, r = password_step("zoe")
    assert r.status_code == 303 and r.headers["location"] == "/login/code"
    assert other.get("/", follow_redirects=False).headers["location"].startswith("/login")
    assert other.get("/ipmi", follow_redirects=False).headers["location"].startswith("/login")
    assert "Das Passwort stimmt. Jetzt noch der Code" in other.get("/login/code").text
    wrong = code_step(other, "12345")
    assert wrong.status_code == 401 and "Dieser Code gilt nicht" in wrong.text
    assert code_step(other, used).status_code == 401                 # der Code vom Einrichten gilt kein zweites Mal
    r = code_step(other, fresh_code("zoe"))
    assert r.status_code == 303 and r.headers["location"] == "/" and "Hallo Zoe" in other.get("/").text
    assert other.get("/login/code", follow_redirects=False).headers["location"] == "/"

    # Wiederherstellungscode: gilt einmal, Schreibweise egal
    third, _ = password_step("zoe")
    r = code_step(third, codes[0].upper().replace("-", " "))
    assert r.status_code == 303 and "Angemeldet mit einem Wiederherstellungscode. Übrig sind noch 9" in third.get("/").text
    fourth, _ = password_step("zoe")
    assert code_step(fourth, codes[0]).status_code == 401
    # nach fünf Fehlversuchen ist für dieses Konto zehn Minuten Schluss – auch mit dem richtigen Code
    for _ in range(4):
        assert code_step(fourth, "999999").status_code == 401
    blocked = code_step(fourth, codes[1])
    assert blocked.status_code == 429 and "Zu viele" in blocked.text
    from app import security
    security.code_limiter.hits.clear()
    assert code_step(fourth, codes[1]).status_code == 303

    # ohne Passwort-Schritt gibt es die Code-Seite nicht; der Schritt verfällt
    anon = TestClient(app, headers=GERMAN)
    assert anon.get("/login/code", follow_redirects=False).headers["location"] == "/login"
    assert anon.post("/login/code", data={"csrf": csrf_of(anon), "code": "123456"}, follow_redirects=False).headers["location"] == "/login"
    late, _ = password_step("zoe")
    monkeypatch.setattr(routes, "PENDING_SECONDS", -1)
    assert late.get("/login/code", follow_redirects=False).headers["location"] == "/login"
    monkeypatch.undo()
    # ein falsches Passwort verrät nicht, ob das Konto einen zweiten Faktor hat
    assert password_step("zoe", "falsches-passwort")[1].status_code == 401
    # wird das Konto zwischen den Schritten gesperrt, endet die Anmeldung
    locked, _ = password_step("zoe")
    with db.get() as conn:
        conn.execute("UPDATE users SET active=0 WHERE username='zoe'")
    assert code_step(locked, codes[2]).headers["location"] == "/login"
    zoe = account("zoe")["id"]
    with db.get() as conn:
        conn.execute("UPDATE users SET active=1 WHERE username='zoe'")
        assert conn.execute("SELECT COUNT(*) FROM recovery_codes WHERE used_at IS NULL AND user_id=?", (zoe,)).fetchone()[0] == 8


def test_neue_codes_und_ausschalten(admin, make_user):
    c = make_user("yann")
    codes = enable(c, "yann")
    assert "Das bisherige Passwort stimmt nicht" in c.post("/konto", data={"csrf": c.csrf, "action": "totp_codes", "current": "x"}).text
    r = c.post("/konto", data={"csrf": c.csrf, "action": "totp_codes", "current": PASSWORD})
    new = re.findall(r"<li>([a-z0-9]{5}-[a-z0-9]{5})</li>", r.text)
    assert len(new) == 10 and not set(new) & set(codes) and "Der zweite Faktor ist eingeschaltet" not in r.text
    session, _ = password_step("yann")
    assert code_step(session, codes[0]).status_code == 401 and code_step(session, new[0]).status_code == 303
    # ausschalten verlangt Passwort und Code
    off = lambda **kw: c.post("/konto", data=dict(csrf=c.csrf, action="totp_off", **kw)).text      # noqa: E731
    assert "Das bisherige Passwort stimmt nicht" in off(current="falsch", code=new[1])
    assert "Dieser Code gilt nicht" in off(current=PASSWORD, code="000000") and account("yann")["totp_on"] == 1
    assert "Der zweite Faktor ist ausgeschaltet" in off(current=PASSWORD, code=fresh_code("yann"))
    row = account("yann")
    assert (row["totp_on"], row["totp_secret"], row["totp_step"]) == (0, "", 0)
    with db.get() as conn:
        assert conn.execute("SELECT COUNT(*) FROM recovery_codes WHERE user_id=?", (row["id"],)).fetchone()[0] == 0
    assert password_step("yann")[1].headers["location"] == "/"
    # was ausgeschaltet ist, lässt sich nicht noch einmal ausschalten oder mit Codes versehen
    assert c.post("/konto", data={"csrf": c.csrf, "action": "totp_codes", "current": PASSWORD}, follow_redirects=False).status_code == 303
    assert c.post("/konto", data={"action": "totp_start", "current": PASSWORD}).status_code == 400          # ohne Formular-Token


def test_zuruecksetzen_durch_administratoren(admin, make_user):
    c = make_user("xaver")
    enable(c, "xaver")
    uid = account("xaver")["id"]
    assert "Zweiter Faktor" in admin.get("/admin/benutzer").text
    page = admin.get("/admin/benutzer/{}".format(uid)).text
    assert "Zweiten Faktor zurücksetzen" in page
    assert c.post("/admin/benutzer/{}".format(uid), data={"csrf": c.csrf, "action": "totp_reset"}).status_code == 403
    r = admin.post("/admin/benutzer/{}".format(uid), data={"csrf": admin.csrf, "action": "totp_reset"})
    assert "Der zweite Faktor von «xaver» ist zurückgesetzt" in r.text and "Zweiten Faktor zurücksetzen" not in r.text
    assert account("xaver")["totp_on"] == 0 and password_step("xaver")[1].headers["location"] == "/"
    # wird ein Benutzer gelöscht, verschwinden seine Codes mit
    enable(c, "xaver")
    r = admin.post("/admin/benutzer/{}".format(uid), data={"csrf": admin.csrf, "action": "delete"})
    assert "ist gelöscht" in r.text, r.text[-1500:]
    with db.get() as conn:
        assert conn.execute("SELECT COUNT(*) FROM recovery_codes WHERE user_id=?", (uid,)).fetchone()[0] == 0


def test_notfall_befehle(admin, make_user, capsys):
    c = make_user("wanda")
    enable(c, "wanda")
    assert rescue.main([]) == 2 and rescue.main(["unsinn", "wanda"]) == 2 and "totp-off" in capsys.readouterr().out
    assert rescue.main(["totp-off", "niemand"]) == 1 and "gibt es nicht" in capsys.readouterr().out
    assert rescue.main(["totp-off", "wanda"]) == 0 and account("wanda")["totp_on"] == 0
    assert rescue.main(["password", "wanda"]) == 0
    password = re.search(r"Neues Passwort für «wanda»: (\S+)", capsys.readouterr().out).group(1)
    assert password_step("wanda")[1].status_code == 401 and password_step("wanda", password)[1].headers["location"] == "/"
    assert c.get("/konto", follow_redirects=False).status_code == 303          # die alte Sitzung gilt nicht mehr
