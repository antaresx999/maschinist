"""Etappe E8, Teil 2: Update-Pläne – mehrere Server in fester Reihenfolge, Zeitplan, Wartungsfenster, Neustart.
Alles gegen ein nachgestelltes ssh (tests/fake_ssh.py); kein Test spielt irgendwo etwas ein."""
import json
import time
from datetime import datetime, timedelta

import pytest

from app import db, hosts, notify, plans, tasks, updates

from .fake_dienste import FakeGotify
from .test_hosts import calls, server, state      # noqa: F401 (calls ist eine Fixture)
from .test_meldungen import gotify, gotify_channel      # noqa: F401 (gotify ist eine Fixture)

URL = "/systeme/plaene"
A, B, C = "192.0.2.21", "192.0.2.22", "192.0.2.23"


@pytest.fixture
def remote(tmp_path, monkeypatch):
    """Die nachgestellten Server merken sich ihre Läufe; Maschinist fragt und wartet ohne Pause."""
    path = tmp_path / "server.json"
    monkeypatch.setenv("FAKE_SSH_STATE", str(path))
    monkeypatch.setattr(updates, "POLL", 0)
    for name in ("REBOOT_GRACE", "REBOOT_POLL", "WAIT"):
        monkeypatch.setattr(plans, name, 0)
    return path


def three(admin):
    return server(admin, "Anton", address=A), server(admin, "Berta", address=B), server(admin, "Cäsar", address=C)


def form(admin, name, order, **more):
    data = {"csrf": admin.csrf, "action": "save", "name": name, "mode": "alles", "notify": "nie", "window_min": "120"}
    data.update({"pos_{}".format(sid): str(pos) for sid, pos in order.items()})
    data.update(more)
    return data


def make(admin, name, order, **more):
    r = admin.post(URL + "/neu", data=form(admin, name, order, **more), follow_redirects=False)
    assert r.status_code == 303, r.text
    return int(r.headers["location"].rsplit("/", 1)[1])


def run(admin, plan_id, name):
    r = admin.post("{}/{}".format(URL, plan_id), data={"csrf": admin.csrf, "action": "run", "confirm": name}, follow_redirects=False)
    assert r.status_code == 303, r.text
    return int(r.headers["location"].rsplit("/", 1)[1])


def job_of(job_id):
    with db.get() as conn:
        return tasks.job(conn, job_id)


def audits(count):
    with db.get() as conn:
        return [(r["action"], r["username"], r["system_name"], r["detail"], r["ok"]) for r in
                db.all_(conn, "SELECT action, username, system_name, detail, ok FROM audit ORDER BY id DESC LIMIT ?", (count,))][::-1]


def update_jobs():
    with db.get() as conn:
        return [(r["system_name"], r["state"], r["username"]) for r in
                db.all_(conn, "SELECT s.name AS system_name, j.state, j.username FROM jobs j JOIN systems s ON s.id=j.system_id "
                              "WHERE j.kind='linux_update' ORDER BY j.id")]


def test_plan_anlegen(admin, clean):
    a, b, c = three(admin)
    assert "Noch kein Plan" in admin.get(URL).text and "Update-Pläne" in admin.get("/systeme").text
    page = admin.get(URL + "/neu").text
    assert "Anton" in page and "Server und Reihenfolge" in page and "Wartungsfenster in Minuten" in page

    def refused(text, **more):
        data = form(admin, more.pop("name", "Nachts"), more.pop("order", {a: 1}), **more)
        r = admin.post(URL + "/neu", data=data)
        assert r.status_code == 400 and text in r.text, r.text[-800:]
        return r

    refused("braucht einen Namen", name=" ")
    refused("mindestens einen Server", order={})
    refused("Zahl von 1 bis 999", order={a: "0"})
    refused("Zahl von 1 bis 999", order={a: "eins"})
    refused("Wähle, was eingespielt wird", mode="aufraeumen")
    refused("mindestens einen Wochentag und eine Uhrzeit", scheduled="1", start_at="02:00")
    refused("mindestens einen Wochentag und eine Uhrzeit", scheduled="1", day_0="1")
    refused("mindestens einen Wochentag und eine Uhrzeit", day_0="1", start_at="25:00")
    r = refused("15 bis 1440 Minuten", window_min="5", order={b: 2, a: 1})
    assert 'name="pos_{}" min="1" max="999" value="2"'.format(b) in r.text         # das Eingetippte bleibt stehen
    with db.get() as conn:
        assert not plans.plans(conn)

    # die Reihenfolge folgt den Zahlen, nicht der Liste
    pid = make(admin, "Nachts", {c: 1, a: 5, b: 3}, mode="sicherheit", reboot="1", notify="immer")
    with db.get() as conn:
        entry = plans.plan(conn, pid)
    assert entry["systems"] == [c, b, a] and entry["system_names"] == ["Cäsar", "Berta", "Anton"]
    assert (entry["mode"], entry["reboot"], entry["keep_going"], entry["notify"], entry["scheduled"]) == ("sicherheit", 1, 0, "immer", 0)
    assert audits(1)[0][:1] + audits(1)[0][3:] == ("plan_saved", "Nachts", 1)
    refused("gibt es schon", name="nachts")
    html = admin.get(URL).text
    assert "Cäsar → Berta → Anton" in html and "nur auf Knopfdruck" in html and "mit Neustart" in html
    html = admin.get("{}/{}".format(URL, pid)).text
    assert 'name="pos_{}" min="1" max="999" value="1"'.format(c) in html and 'name="pos_{}" min="1" max="999" value="3"'.format(a) in html
    # ändern: ein Server fällt weg
    r = admin.post("{}/{}".format(URL, pid), data=form(admin, "Nachts", {a: 2, b: 1}, keep_going="1"), follow_redirects=True)
    assert "Der Plan ist gespeichert." in r.text
    with db.get() as conn:
        entry = plans.plan(conn, pid)
    assert entry["systems"] == [b, a] and entry["keep_going"] == 1 and entry["reboot"] == 0
    # ein gelöschtes System fällt aus dem Plan
    with db.get() as conn:
        conn.execute("DELETE FROM systems WHERE id=?", (b,))
        assert plans.plan(conn, pid)["systems"] == [a] and plans.plans(conn)[0]["system_names"] == ["Anton"]
    # löschen
    r = admin.post("{}/{}".format(URL, pid), data={"csrf": admin.csrf, "action": "delete"}, follow_redirects=True)
    assert "Der Plan ist gelöscht." in r.text and "Noch kein Plan" in r.text and audits(1)[0][0] == "plan_deleted"
    assert admin.get("{}/{}".format(URL, pid)).status_code == 404


def test_gruppe_uebernehmen(admin, clean):
    a, b, c = three(admin)
    with db.get() as conn:
        gid = conn.execute("INSERT INTO system_groups (name) VALUES ('Keller')").lastrowid
        conn.execute("UPDATE systems SET group_id=? WHERE id IN (?,?)", (gid, a, c))
    html = admin.get(URL + "/neu").text
    assert "Alle Server einer Gruppe eintragen:" in html and "{}/neu?gruppe={}".format(URL, gid) in html
    html = admin.get("{}/neu?gruppe={}".format(URL, gid)).text
    assert 'name="pos_{}" min="1" max="999" value="1"'.format(a) in html and 'name="pos_{}" min="1" max="999" value="2"'.format(c) in html
    assert 'name="pos_{}" min="1" max="999" value=""'.format(b) in html


def test_plan_ausfuehren(admin, clean, remote, calls):      # noqa: F811
    a, b, c = three(admin)
    pid = make(admin, "Alle drei", {b: 1, c: 2, a: 3})
    # erst mit dem eingetippten Namen
    r = admin.post("{}/{}".format(URL, pid), data={"csrf": admin.csrf, "action": "run", "confirm": "falsch"})
    assert r.status_code == 400 and "Es wurde nichts gestartet" in r.text and not update_jobs()
    job_id = run(admin, pid, "alle drei")
    assert run(admin, pid, "Alle drei") == job_id                    # der Plan läuft nie zweimal zugleich
    assert "Der Plan läuft gerade:" in admin.get("{}/{}".format(URL, pid)).text
    calls.write_text("")
    assert tasks.run_job(job_id) == "done"
    job = job_of(job_id)
    assert job["result"] == "3 von 3 Servern aktualisiert." and job["username"] == "admin"
    assert "== 1/3: Berta" in job["log"] and "== 3/3: Anton" in job["log"] and job["log"].count(": Fertig.") == 3
    assert update_jobs() == [("Berta", "done", "admin"), ("Cäsar", "done", "admin"), ("Anton", "done", "admin")]
    # einer nach dem anderen, in der Reihenfolge des Plans
    started = [line.split()[-3] for line in calls.read_text().splitlines() if line.endswith(" einspielen alles")]
    assert started == [B, C, A]
    assert [(x[0], x[2], x[3]) for x in audits(4)] == [("plan_run", "", "Alle drei"), ("host_update", "Berta", "alles · Plan «Alle drei»"),
                                                       ("host_update", "Cäsar", "alles · Plan «Alle drei»"), ("host_update", "Anton", "alles · Plan «Alle drei»")]
    assert all(state(s)["n_updates"] == 0 for s in (a, b, c))
    # die Seite des Laufs nennt die Server mit ihren Läufen
    html = admin.get("{}/lauf/{}".format(URL, job_id)).text
    assert "Planlauf {}: Alle drei".format(job_id) in html and html.count("/systeme/{}/lauf/".format(b)) == 1 and "Zurück zum Plan" in html
    assert "Letzte Läufe" in admin.get("{}/{}".format(URL, pid)).text and "3 von 3 Servern aktualisiert." in admin.get(URL).text + admin.get("{}/{}".format(URL, pid)).text
    assert admin.get("{}/lauf/999999".format(URL)).status_code == 404


def test_plan_haelt_bei_fehler_an(admin, clean, remote, monkeypatch, gotify):      # noqa: F811
    a, b, c = three(admin)
    gotify_channel(admin, gotify)
    monkeypatch.setenv("FAKE_SSH_FAIL_AT", B)
    pid = make(admin, "Reihe", {a: 1, b: 2, c: 3}, notify="fehler")
    job_id = run(admin, pid, "Reihe")
    assert tasks.run_job(job_id) == "failed"
    job = job_of(job_id)
    assert job["result"] == "1 von 3 Servern aktualisiert; gescheitert: Berta; nicht begonnen: Cäsar."
    assert "Berta ist gescheitert: Der Lauf ist gescheitert (Rückgabe 100)" in job["log"] and "Cäsar: nicht begonnen." in job["log"]
    assert update_jobs() == [("Anton", "done", "admin"), ("Berta", "failed", "admin")] and state(c)["n_updates"] == 4
    assert gotify.messages == [{"title": "[Maschinist] Update-Plan «Reihe»: nicht alles gelang", "priority": 8, "message": job["result"]}]
    assert "Ergebnis gemeldet (Kanäle: 1)." in job["log"]

    # «weitermachen»: der dritte kommt trotzdem dran
    admin.post("{}/{}".format(URL, pid), data=form(admin, "Reihe", {b: 1, c: 2}, keep_going="1", notify="nie"))
    job_id = run(admin, pid, "Reihe")
    assert tasks.run_job(job_id) == "failed"
    assert job_of(job_id)["result"] == "1 von 2 Servern aktualisiert; gescheitert: Berta." and state(c)["n_updates"] == 0
    assert len(gotify.messages) == 1                                 # «nie»: keine Meldung

    # ein Server ohne Freigabe scheitert, ohne dass etwas an ihn geht
    monkeypatch.delenv("FAKE_SSH_FAIL_AT")
    monkeypatch.setenv("FAKE_SSH_LOCKED", "1")
    assert hosts.poll(a, force=True) is True
    monkeypatch.delenv("FAKE_SSH_LOCKED")
    admin.post("{}/{}".format(URL, pid), data=form(admin, "Reihe", {a: 1}, notify="immer"))
    job_id = run(admin, pid, "Reihe")
    assert tasks.run_job(job_id) == "failed" and "Einspielen nicht freigegeben" in job_of(job_id)["log"]
    assert gotify.messages[-1]["priority"] == 8


def test_plan_meldet_gelungenen_lauf(admin, clean, remote, gotify):      # noqa: F811
    a, b, c = three(admin)
    gotify_channel(admin, gotify)
    gotify_channel(admin, gotify, name="Nur Schlimmes", only_critical="1")
    pid = make(admin, "Leise", {a: 1}, notify="immer")
    job_id = run(admin, pid, "Leise")
    assert tasks.run_job(job_id) == "done"
    # nur der Kanal für alles bekommt die gute Nachricht, mit niedriger Dringlichkeit
    assert gotify.messages == [{"title": "[Maschinist] Update-Plan «Leise»: fertig", "priority": 2, "message": "1 von 1 Servern aktualisiert."}]
    sent, errors = notify.announce("Titel", "Text", failed=True)
    assert sent == 2 and not errors and len(gotify.messages) == 3


def test_plan_neustart(admin, clean, remote):
    a, b, c = three(admin)
    # ohne den Haken startet der Plan keinen Server neu
    pid = make(admin, "Ohne", {a: 1})
    assert tasks.run_job(run(admin, pid, "Ohne")) == "done"
    assert state(a)["data"]["os"]["reboot"] is True and "rebooted" not in json.loads(remote.read_text())
    # mit dem Haken: neu starten, warten, bis er wieder antwortet, dann der nächste
    pid = make(admin, "Mit", {b: 1, c: 2}, reboot="1")
    job_id = run(admin, pid, "Mit")
    assert tasks.run_job(job_id) == "done"
    job = job_of(job_id)
    assert "Berta startet neu; der Plan wartet, bis er wieder antwortet." in job["log"] and "Berta antwortet wieder." in job["log"]
    assert job["log"].index("Berta antwortet wieder.") < job["log"].index("== 2/2: Cäsar")
    others = json.loads(remote.read_text())["others"]
    assert others[B]["rebooted"] is True and others[C]["rebooted"] is True
    assert state(b)["data"]["os"]["reboot"] is False and state(b)["data"]["os"]["uptime"] == 60
    assert [(x[0], x[1], x[2], x[3]) for x in audits(2)] == [("host_update", "admin", "Cäsar", "alles · Plan «Mit»"),
                                                             ("host_reboot", "admin", "Cäsar", "Plan «Mit»")]
    with db.get() as conn:          # während des Neustarts in Wartung: keine Störungsmeldungen
        assert conn.execute("SELECT maintenance_until > datetime('now', '+15 minutes') FROM systems WHERE id=?", (b,)).fetchone()[0] == 1
        assert conn.execute("SELECT maintenance_until FROM systems WHERE id=?", (a,)).fetchone()[0] is None


def test_server_kommt_nicht_wieder(admin, clean, remote, monkeypatch):
    a, b, c = three(admin)
    monkeypatch.setattr(plans, "REBOOT_PATIENCE", 0)
    pid = make(admin, "Hängt", {a: 1, b: 2}, reboot="1")
    job_id = run(admin, pid, "Hängt")
    assert tasks.run_job(job_id) == "failed"
    job = job_of(job_id)
    assert "antwortet nach dem Neustart seit einer Viertelstunde nicht" in job["log"] and "gescheitert: Anton; nicht begonnen: Berta" in job["result"]
    assert state(b)["n_updates"] == 4


def test_zeitplan_und_fenster(admin, clean, remote):
    a, b, c = three(admin)
    night = datetime(2026, 12, 14, 2, 0)                    # der Beginn eines Fensters
    day = str(night.weekday())
    pid = make(admin, "Nachts", {a: 1, b: 2}, scheduled="1", start_at="02:00", window_min="60", **{"day_" + day: "1"})
    with db.get() as conn:
        entry = plans.plan(conn, pid)
    assert entry["days"] == [night.weekday()] and plans.due(entry, night) == night and plans.due(entry, night + timedelta(minutes=59)) == night
    assert plans.due(entry, night - timedelta(minutes=1)) is None and plans.due(entry, night + timedelta(minutes=60)) is None
    assert plans.due(entry, night + timedelta(days=1)) is None                                          # falscher Wochentag
    assert plans.next_run(entry, night - timedelta(hours=3)) == night and plans.next_run(entry, night) == night + timedelta(days=7)
    assert "nächster Lauf:" in admin.get(URL).text and "nächster Lauf:" in admin.get("{}/{}".format(URL, pid)).text
    # ausserhalb des Fensters beginnt nichts
    assert plans.tick(night - timedelta(minutes=1)) == [] and plans.tick(night + timedelta(hours=2)) == []
    # im Fenster: einmal
    started = plans.tick(night + timedelta(minutes=5))
    assert len(started) == 1 and plans.tick(night + timedelta(minutes=6)) == [] and plans.tick(night + timedelta(minutes=50)) == []
    job = job_of(started[0])
    left = json.loads(job["params"])["until"] - time.time()
    assert 54 * 60 < left <= 55 * 60 and job["username"] == "" and job["title"] == "Nachts"
    assert audits(1)[0][:4] == ("plan_run", "Plan «Nachts»", "", "nach Zeitplan")
    assert tasks.run_job(started[0]) == "done"
    # wer nach Zeitplan läuft, steht als Plan im Protokoll und an den Läufen
    assert update_jobs() == [("Anton", "done", "Plan «Nachts»"), ("Berta", "done", "Plan «Nachts»")]
    assert audits(1)[0][:4] == ("host_update", "Plan «Nachts»", "Berta", "alles · Plan «Nachts»")
    # eine Woche später wieder
    assert len(plans.tick(night + timedelta(days=7, minutes=1))) == 1

    # ist das Fenster zu Ende, beginnt der Plan keinen weiteren Server
    pid = make(admin, "Zu spät", {a: 1, c: 2})
    with db.get() as conn:
        late = plans.start(conn, plans.plan(conn, pid), until=time.time() - 1)
    assert tasks.run_job(late) == "failed"
    assert job_of(late)["result"] == "0 von 2 Servern aktualisiert; nicht begonnen: Anton, Cäsar."
    assert "Das Wartungsfenster ist zu Ende: Anton wird nicht mehr begonnen." in job_of(late)["log"] and state(c)["n_updates"] == 4

    # ein Fenster über Mitternacht gehört zum Tag seines Beginns
    pid = make(admin, "Spät", {c: 1}, scheduled="1", start_at="23:30", window_min="120", **{"day_" + day: "1"})
    with db.get() as conn:
        entry = plans.plan(conn, pid)
    begin = datetime(2026, 12, 14, 23, 30)
    assert plans.due(entry, datetime(2026, 12, 15, 0, 45)) == begin and plans.due(entry, datetime(2026, 12, 14, 0, 45)) is None

    # ein Plan, der mitten in seinem Fenster gespeichert wird, beginnt nicht von selbst sofort
    now = datetime.now()
    opened = (now - timedelta(minutes=1)).strftime("%H:%M")
    if (now - timedelta(minutes=1)).date() == now.date():
        make(admin, "Eben", {c: 1}, scheduled="1", start_at=opened, window_min="60", **{"day_{}".format(now.weekday()): "1"})
        assert plans.tick() == []
    # ein ausgeschalteter Zeitplan beginnt nie
    pid = make(admin, "Aus", {c: 1}, start_at="02:00", **{"day_" + day: "1"})
    with db.get() as conn:
        assert plans.due(plans.plan(conn, pid), night) is None and plans.next_run(plans.plan(conn, pid), night) is None


def test_rechte(admin, clean, make_user, remote):
    a, b, c = three(admin)
    pid = make(admin, "Plan", {a: 1})
    job_id = run(admin, pid, "Plan")
    reader, nobody, writer = make_user("planleserin", {"systeme": 1}), make_user("ohneplan", {"ipmi": 2}), make_user("planerin", {"systeme": 2})
    html = reader.get(URL).text
    assert "Plan" in html and "Neuer Plan" not in html and "{}/{}".format(URL, pid) + '"' not in html
    assert reader.get("{}/lauf/{}".format(URL, job_id)).status_code == 200
    for client in (reader, nobody):
        assert client.get(URL + "/neu").status_code == 403 and client.get("{}/{}".format(URL, pid)).status_code == 403
        assert client.post(URL + "/neu", data=form(client, "Fremd", {a: 1})).status_code == 403
        assert client.post("{}/{}".format(URL, pid), data={"csrf": client.csrf, "action": "run", "confirm": "Plan"}).status_code == 403
        assert client.post("{}/{}".format(URL, pid), data={"csrf": client.csrf, "action": "delete"}).status_code == 403
    assert nobody.get(URL).status_code == 403 and nobody.get("{}/lauf/{}".format(URL, job_id)).status_code == 403
    assert admin.post(URL + "/neu", data=dict(form(admin, "Ohne Marke", {a: 1}), csrf="falsch")).status_code == 400
    assert "Neuer Plan" in writer.get(URL).text and writer.get("{}/{}".format(URL, pid)).status_code == 200
    assert make(writer, "Ihrer", {b: 1})
    assert tasks.run_job(job_id) == "done"
