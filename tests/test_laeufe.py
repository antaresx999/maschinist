"""Aktionen als eigener Lauf auf dem Server, die Prüfung «steht ein Update der Anwendung bereit?» und der
Anwendungs-Schritt im Update-Plan. Alles gegen das nachgestellte ssh; kein Test führt irgendwo einen Befehl aus."""
import json

import pytest

from app import appfiles, apps, config, db, plans, tasks, updates

from .fake_ssh import ACTIONS, APP_UNIT
from .test_anwendungen import audits, entry_of, make
from .test_dateien import action_id
from .test_hosts import calls, server      # noqa: F401 (calls ist eine Fixture)
from .test_plaene import job_of, make as make_plan, run as run_plan

URL = "/anwendungen"
A, B = "192.0.2.21", "192.0.2.22"
ROLES = {"actions": "app-update | Aktualisieren\napp-pruefen | Auf Update prüfen\ncache-leeren", "update_action": "app-update", "check_action": "app-pruefen"}


@pytest.fixture
def remote(tmp_path, monkeypatch):
    """Die nachgestellten Server merken sich ihre Läufe; Maschinist fragt und wartet ohne Pause."""
    path = tmp_path / "server.json"
    monkeypatch.setenv("FAKE_SSH_STATE", str(path))
    monkeypatch.setattr(updates, "POLL", 0)
    for name in ("REBOOT_GRACE", "REBOOT_POLL", "WAIT", "APP_POLL", "APP_PATIENCE"):
        monkeypatch.setattr(plans, name, 0)
    return path


def ran(remote, address=A):      # noqa: F811
    """Welche Aktionen der nachgestellte Server ausgeführt hat."""
    everything = json.loads(remote.read_text()) if remote.exists() else {}
    return (everything if address == A else everything.get("others", {}).get(address, {})).get("ran", [])


def press(admin, app_id, name, expect=303):
    r = admin.post("{}/{}/aktion/{}".format(URL, app_id, action_id(app_id, name)), data={"csrf": admin.csrf}, follow_redirects=False)
    assert r.status_code == expect, r.text[-500:]
    return r.headers["location"] if expect == 303 else r


def test_aktion_als_lauf(admin, clean, remote, calls, make_user):      # noqa: F811
    sid = server(admin)
    app_id = make(admin, "Muster-Anwendung", sid, unit=APP_UNIT, actions="cache-leeren | Zwischenspeicher leeren\nkaputt | Geht schief\nnicht-da")
    assert "bricht eine Aktion nach 110 Sekunden ab" not in admin.get("{}/{}".format(URL, app_id)).text
    where = press(admin, app_id, "cache-leeren")
    job_id = int(where.rsplit("/", 1)[1])
    assert where == "{}/{}/lauf/{}".format(URL, app_id, job_id) and "starten" not in calls.read_text()       # der Auftrag wartet auf den Zeitgeber
    page = admin.get(where).text
    assert "Zwischenspeicher leeren: Muster-Anwendung" in page and 'http-equiv="refresh"' in page and ">wartet</span>" in page
    assert press(admin, app_id, "cache-leeren") == where                # dieselbe Aktion noch einmal: derselbe Lauf
    assert tasks.run_job(job_id) == "done"
    job = job_of(job_id)
    assert job["result"] == "Die Aktion ist gelaufen, ohne Fehler." and job["username"] == "admin" and job["system_id"] == sid
    # die Ausgabe kam in Stücken, die mitten in einer Zeile und in einem Zeichen enden – im Protokoll stehen ganze Zeilen
    for line in ("== cache-leeren", "Schritt 1 von 3 – Größe geprüft", "Schritt 2 von 3", "[ende]", "Schritt 3 von 3", "fertig"):
        assert "\n{}\n".format(line) in "\n" + job["log"] + "\n", line
    said = calls.read_text()
    assert "192.0.2.21 starten cache-leeren" in said and "192.0.2.21 verlauf cache-leeren 0" in said and " aktion cache-leeren" not in said
    assert ACTIONS["cache-leeren"] not in said                          # der Befehl steht nur auf dem Server
    assert audits(1) == [("app_custom", "admin", 1, "Muster-Anwendung – Zwischenspeicher leeren (cache-leeren): Rückgabe 0")]
    page = admin.get(where).text
    assert "Schritt 3 von 3" in page and ">fertig</span>" in page and 'http-equiv="refresh"' not in page and "Zur Anwendung" in page
    shown = admin.get("{}/{}".format(URL, app_id)).text
    assert "Letzte Läufe" in shown and 'href="{}"'.format(where) in shown
    # ein Befehl, der scheitert; eine Aktion, die der Server nicht kennt
    bad = int(press(admin, app_id, "kaputt").rsplit("/", 1)[1])
    assert tasks.run_job(bad) == "failed" and job_of(bad)["result"] == "Die Aktion meldet einen Fehler (Rückgabe 1)."
    assert audits(1) == [("app_custom", "admin", 0, "Muster-Anwendung – Geht schief (kaputt): Rückgabe 1")]
    gone = int(press(admin, app_id, "nicht-da").rsplit("/", 1)[1])
    assert tasks.run_job(gone) == "failed" and "Der Server hat diese Aktion nicht freigegeben" in job_of(gone)["result"]
    assert audits(1)[0][:3] == ("app_custom", "admin", 0) and ran(remote) == ["cache-leeren", "kaputt"]
    # nur Administratoren; und nur unter der Anwendung, zu der der Lauf gehört
    other = make(admin, "Andere", sid, unit=APP_UNIT)
    assert admin.get("{}/{}/lauf/{}".format(URL, other, job_id)).status_code == 404
    assert admin.get("{}/{}/lauf/999999".format(URL, app_id)).status_code == 404
    assert make_user("laufschreiberin", {"anwendungen": 2}).get(where).status_code == 403


def test_aeltere_programme_auf_dem_server(admin, clean, remote, calls, monkeypatch):      # noqa: F811
    """Kennt der Server den eigenen Lauf noch nicht, läuft die Aktion wie bisher: sofort, höchstens 110 Sekunden."""
    for name, value in (("FAKE_SSH_PFLEGEN", "6"), ("FAKE_SSH_LESEN", "9")):
        monkeypatch.setenv(name, value)
        sid = server(admin, "Server " + name[-5:])
        app_id = make(admin, "Anwendung " + name[-5:], sid, unit=APP_UNIT, actions="cache-leeren | Zwischenspeicher leeren")
        assert "bricht eine Aktion nach 110 Sekunden ab" in admin.get("{}/{}".format(URL, app_id)).text
        r = press(admin, app_id, "cache-leeren", expect=200)
        assert "Die Aktion ist gelaufen, ohne Fehler." in r.text and "starten" not in calls.read_text()
        monkeypatch.delenv(name)
        with db.get() as conn:
            conn.execute("DELETE FROM systems WHERE id=?", (sid,))


def test_update_pruefen(admin, clean, remote, monkeypatch):      # noqa: F811
    sid = server(admin)
    for field in ("update_action", "check_action"):
        r = make(admin, "Probe", sid, expect=400, unit=APP_UNIT, **dict(ROLES, **{field: "gibt-es-nicht"}))
        assert "«gibt-es-nicht» steht nicht unter den Aktionen" in r.text
    app_id = make(admin, "Muster-Anwendung", sid, unit=APP_UNIT, **ROLES)
    entry = entry_of(app_id)
    assert (entry["update_action"], entry["check_action"], entry["update_available"], entry["update_checked_at"]) == ("app-update", "app-pruefen", None, None)
    form = admin.get("{}/{}/bearbeiten".format(URL, app_id)).text
    assert 'name="update_action" maxlength="32" value="app-update"' in form and 'name="check_action" maxlength="32" value="app-pruefen"' in form
    shown = admin.get("{}/{}".format(URL, app_id)).text
    assert "Jetzt prüfen" in shown and ">Update</span>" in shown and ">Prüfung</span>" in shown
    check = lambda: admin.post("{}/{}/update-pruefen".format(URL, app_id), data={"csrf": admin.csrf}, follow_redirects=True).text      # noqa: E731
    assert "Die Anwendung ist aktuell." in check() and entry_of(app_id)["update_available"] == 0
    assert audits(1) == [("app_custom", "admin", 1, "Muster-Anwendung – app-pruefen: Fassung 2.0 ist aktuell")]
    monkeypatch.setenv("FAKE_SSH_UPDATE", "1")
    shown = check()
    entry = entry_of(app_id)
    assert "Ein Update steht bereit." in shown and (entry["update_available"], entry["update_detail"]) == (1, "Fassung 2.1 steht bereit")
    assert "Update bereit: Muster-Anwendung" in admin.get("/").text
    # fällig ist die nächste Prüfung nach einem Tag – eine gescheiterte schon nach sechs Stunden

    def age(hours):
        with db.get() as conn:
            conn.execute("UPDATE app_updates SET checked_at=datetime('now', ?)", ("-{} hours".format(hours),))

    assert appfiles.check_due() == []
    age(23)
    assert appfiles.check_due() == []
    age(25)
    assert appfiles.check_due() == [app_id] and appfiles.check_due() == []          # geprüft, also nicht mehr fällig
    assert audits(1) == [("app_custom", "", 1, "Muster-Anwendung – app-pruefen: Fassung 2.1 steht bereit")]       # von Maschinist selbst
    monkeypatch.setenv("FAKE_SSH_CHECKFAIL", "1")
    shown = check()
    entry = entry_of(app_id)
    assert "Rückgabe 3: fatal: unable to access the repository" in shown and entry["update_available"] is None and entry["update_checked_at"]
    assert "Die Prüfung ist gescheitert." in admin.get("{}/{}".format(URL, app_id)).text and "Update bereit" not in admin.get("/").text
    age(5)
    assert appfiles.check_due() == []
    age(7)
    assert appfiles.check_due() == [app_id]
    monkeypatch.delenv("FAKE_SSH_CHECKFAIL")
    # hat der Server die Aktion nicht (mehr) freigegeben, fragt Maschinist nicht von selbst
    age(48)
    monkeypatch.setenv("FAKE_SSH_NOFILES", "1")
    apps.poll_system(sid)
    assert appfiles.check_due() == []
    monkeypatch.delenv("FAKE_SSH_NOFILES")
    apps.poll_system(sid)
    assert appfiles.check_due() == [app_id] and entry_of(app_id)["update_available"] == 1
    # nach dem Update prüft Maschinist gleich noch einmal
    job_id = int(press(admin, app_id, "app-update").rsplit("/", 1)[1])
    assert tasks.run_job(job_id) == "done" and entry_of(app_id)["update_available"] == 0
    assert ran(remote)[-2:] == ["app-update", "app-pruefen"]
    # eine andere Prüf-Aktion: Der alte Stand gilt nicht mehr
    admin.post("{}/{}/bearbeiten".format(URL, app_id), data=dict(ROLES, csrf=admin.csrf, action="save", name="Muster-Anwendung", system_id=str(sid),
                                                                 unit=APP_UNIT, verify="1", check_action=""))
    entry = entry_of(app_id)
    assert entry["check_action"] == "" and entry["update_checked_at"] is None
    assert admin.post("{}/{}/update-pruefen".format(URL, app_id), data={"csrf": admin.csrf}).status_code == 400


def test_plan_mit_anwendungen(admin, clean, remote, calls, monkeypatch):      # noqa: F811
    a, b = server(admin, "Anton", address=A), server(admin, "Berta", address=B)
    first = make(admin, "Post Anton", a, unit=APP_UNIT, **ROLES)
    make(admin, "Ohne Update", a, unit=APP_UNIT, actions="cache-leeren")
    second = make(admin, "Post Berta", b, unit=APP_UNIT, **ROLES)
    with db.get() as conn:
        conn.execute("UPDATE systems SET maintenance_until='2026-01-01 00:00:00' WHERE id=?", (a,))
    form = admin.get("/systeme/plaene/neu").text
    assert "Danach die Anwendungen des Servers aktualisieren" in form
    # ohne den Haken bleibt alles wie bisher
    plain = make_plan(admin, "Nur System", {a: 1})
    assert tasks.run_job(run_plan(admin, plain, "Nur System")) == "done" and "app-update" not in ran(remote)
    pid = make_plan(admin, "Mit Anwendungen", {a: 1, b: 2}, apps="1")
    with db.get() as conn:
        assert plans.plan(conn, pid)["apps"] == 1
    assert "mit Anwendungen" in admin.get("/systeme/plaene").text
    job_id = run_plan(admin, pid, "Mit Anwendungen")
    assert tasks.run_job(job_id) == "done", job_of(job_id)["log"]
    log = job_of(job_id)["log"]
    assert "Anwendung «Post Anton», Auftrag" in log and "«Post Anton» ist wieder in Ordnung." in log and "Ohne Update" not in log
    assert log.index("Post Anton") < log.index("Berta") < log.index("Post Berta")       # erst der ganze erste Server
    assert "app-update" in ran(remote, A) and "app-update" in ran(remote, B) and "cache-leeren" not in ran(remote, A)
    said = calls.read_text()
    assert said.index("{} einspielen alles".format(A), said.index("Mit Anwendungen") if "Mit Anwendungen" in said else 0) < said.rindex("{} starten app-update".format(A)) \
        < said.rindex("{} einspielen alles".format(B)) < said.rindex("{} starten app-update".format(B))
    with db.get() as conn:      # die Wartung steht danach wieder, wie sie war
        assert conn.execute("SELECT maintenance_until FROM systems WHERE id=?", (a,)).fetchone()[0] == "2026-01-01 00:00:00"
        assert conn.execute("SELECT maintenance_until FROM systems WHERE id=?", (b,)).fetchone()[0] is None
        runs = [(r["username"], r["state"]) for r in db.all_(conn, "SELECT username, state FROM jobs WHERE kind=? ORDER BY id", (appfiles.KIND,))]
    assert runs == [("admin", "done"), ("admin", "done")]
    assert entry_of(first)["level"] == "ok" and entry_of(second)["level"] == "ok"
    # die Anwendung kommt nach ihrem Update nicht hoch: Der Plan hält an, der zweite Server kommt nicht dran
    monkeypatch.setenv("FAKE_SSH_UNLISTED", "1")          # so liest Maschinist den Dienst nicht als freigegeben – er läuft aber
    with db.get() as conn:
        conn.execute("UPDATE apps SET unit='gibt-es-nicht.service' WHERE id=?", (first,))
    job_id = run_plan(admin, pid, "Mit Anwendungen")
    assert tasks.run_job(job_id) == "failed"
    job = job_of(job_id)
    assert "Die Anwendung «Post Anton» ist nach ihrem Update nicht wieder in Ordnung." in job["log"] and "Berta" in job["result"]
    assert "Post Berta" not in job["log"].split("nicht wieder in Ordnung")[1]
    monkeypatch.delenv("FAKE_SSH_UNLISTED")
    # die Aktion scheitert: Der Plan nennt den Grund; mit «weitermachen» kommt der nächste Server trotzdem dran
    with db.get() as conn:
        conn.execute("UPDATE apps SET unit=?, update_action='kaputt' WHERE id=?", (APP_UNIT, first))
        conn.execute("UPDATE app_actions SET name='kaputt' WHERE app_id=? AND name='app-update'", (first,))
    keep = make_plan(admin, "Weiter", {a: 1, b: 2}, apps="1", keep_going="1")
    job_id = run_plan(admin, keep, "Weiter")
    assert tasks.run_job(job_id) == "failed"
    job = job_of(job_id)
    assert "Anwendung «Post Anton»: Die Aktion meldet einen Fehler (Rückgabe 1)." in job["log"] and "«Post Berta» ist wieder in Ordnung." in job["log"]
    assert "1 von 2" in job["result"] and "Anton" in job["result"]
    # ältere Programme auf dem Server: Der Plan sagt es, statt die Aktion abgeschnitten laufen zu lassen
    monkeypatch.setenv("FAKE_SSH_PFLEGEN", "6")
    admin.post("/systeme/{}".format(b), data={"csrf": admin.csrf})
    only = make_plan(admin, "Alt", {b: 1}, apps="1")
    job_id = run_plan(admin, only, "Alt")
    assert tasks.run_job(job_id) == "failed" and "ältere Fassungen der Programme" in job_of(job_id)["log"]


def test_schritt_16_mit_vorhandenen_zeilen(tmp_path, monkeypatch):
    """Schritt 16 ergänzt Anwendungen und Pläne – geprüft über db.init an einer Datenbank auf dem Stand von Schritt 15,
    in der schon eine Anwendung mit Aktion und ein Plan stehen."""
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "alt.db")
    with monkeypatch.context() as patch:
        patch.setattr(db, "MIGRATIONS", db.MIGRATIONS[:15])
        db.init()
    with db.get() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 15
        conn.execute("INSERT INTO systems (id, name) VALUES (1, 'Altbestand')")
        conn.execute("INSERT INTO apps (id, system_id, name, unit) VALUES (1, 1, 'Alt', 'alt.service')")
        conn.execute("INSERT INTO app_actions (app_id, name, label) VALUES (1, 'update', 'Aktualisieren')")
        conn.execute("INSERT INTO update_plans (name, mode, systems) VALUES ('Nachts', 'alles', '[1]')")
    db.init()
    with db.get() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == len(db.MIGRATIONS) >= 16
        entry = apps.get(conn, 1)
        assert (entry["update_action"], entry["check_action"], entry["update_available"]) == ("", "", None)
        assert [a["name"] for a in apps.actions(conn, 1)] == ["update"]
        assert conn.execute("SELECT apps FROM update_plans").fetchone()[0] == 0


def test_platzhalter_statt_befehl(admin, clean, remote, calls):      # noqa: F811
    """Steht auf dem Server noch der Platzhalter aus der Anleitung, warnt Maschinist und löst die Aktion nicht aus."""
    sid = server(admin)
    app_id = make(admin, "Muster-Anwendung", sid, unit=APP_UNIT, actions="cache-leeren | Zwischenspeicher leeren\nkopiert | Auf Update prüfen",
                  check_action="kopiert")
    shown = admin.get("{}/{}".format(URL, app_id)).text
    good, bad = action_id(app_id, "cache-leeren"), action_id(app_id, "kopiert")
    assert 'href="{}/{}/aktion/{}"'.format(URL, app_id, good) in shown and 'href="{}/{}/aktion/{}"'.format(URL, app_id, bad) not in shown
    assert ">Platzhalter</span>" in shown and shown.count("der Platzhalter aus der Anleitung, nicht der Befehl") == 1 and "Jetzt prüfen" not in shown
    form = admin.get("{}/{}/aktion/{}".format(URL, app_id, bad)).text
    assert "der Platzhalter aus der Anleitung" in form and '<button class="btn danger">' not in form
    calls.write_text("")
    for path in ("aktion/{}".format(bad), "update-pruefen"):
        r = admin.post("{}/{}/{}".format(URL, app_id, path), data={"csrf": admin.csrf}, follow_redirects=True)
        assert "der Platzhalter aus der Anleitung" in r.text, path
    with db.get() as conn:
        conn.execute("DELETE FROM app_updates")
    assert appfiles.check_due() == [] and ran(remote) == []
    assert "starten" not in calls.read_text() and " aktion " not in calls.read_text()
    # die gute Aktion daneben geht wie immer
    assert tasks.run_job(int(press(admin, app_id, "cache-leeren").rsplit("/", 1)[1])) == "done"
