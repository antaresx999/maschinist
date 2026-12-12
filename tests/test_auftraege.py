"""Etappe E1: Zeitgeber und Aufträge."""
import time

from app import db, tasks

URL = "/admin/auftraege"


def state(job_id):
    with db.get() as conn:
        return tasks.job(conn, job_id)


def test_auftrag_laeuft_und_scheitert(admin, clean, monkeypatch):
    def work(job, write):
        write("erste Zeile")
        write("zweite Zeile\n")
        if job["params"].get("kaputt"):
            raise tasks.Failed("Das ging nicht.")
        if job["params"].get("absturz"):
            raise ZeroDivisionError("unerwartet")
        return "{} erledigt".format(job["params"]["was"])

    monkeypatch.setitem(tasks.HANDLERS, "probe", work)
    with db.get() as conn:
        me = db.one(conn, "SELECT id, username FROM users WHERE username='admin'")
        good = tasks.submit(conn, "probe", "Probelauf", user=me, params={"was": "alles"})
        bad = tasks.submit(conn, "probe", params={"kaputt": 1})
        crash = tasks.submit(conn, "probe", params={"absturz": 1})
        assert tasks.pending(conn, "probe") and not tasks.pending(conn, "backup")
    assert state(good)["state"] == "queued" and "wartet" in admin.get(URL).text

    assert tasks.run_job(good) == "done" and tasks.run_job(good) is None            # läuft nur einmal
    row = state(good)
    assert (row["state"], row["result"], row["log"], row["username"]) == ("done", "alles erledigt", "erste Zeile\nzweite Zeile\n", "admin")
    assert row["started_at"] and row["finished_at"]
    assert tasks.run_job(bad) == "failed" and state(bad)["result"] == "Das ging nicht."
    assert tasks.run_job(crash) == "failed" and state(crash)["result"] == "unerwartet"      # der Dienst läuft weiter
    with db.get() as conn:
        assert not tasks.pending(conn, "probe")

    html = admin.get(URL).text
    assert "fertig" in html and "gescheitert" in html and "Probelauf" in html and "Das ging nicht." in html
    page = admin.get("{}/{}".format(URL, good)).text
    assert "Auftrag {}".format(good) in page and "erste Zeile\nzweite Zeile" in page and "alles erledigt" in page
    assert 'http-equiv="refresh"' not in page and admin.get(URL + "/999999").status_code == 404
    try:
        with db.get() as conn:
            tasks.submit(conn, "gibt-es-nicht")
        raise AssertionError("hätte abweisen müssen")
    except ValueError:
        pass


def test_nach_neustart_ist_unterbrochen(admin, clean, monkeypatch):
    monkeypatch.setitem(tasks.HANDLERS, "probe", lambda job, write: "ok")
    with db.get() as conn:
        running = tasks.submit(conn, "probe")
        waiting = tasks.submit(conn, "probe")
        conn.execute("UPDATE jobs SET state='running', started_at=datetime('now') WHERE id=?", (running,))
    assert 'http-equiv="refresh"' in admin.get(URL).text                             # solange etwas läuft, lädt die Seite neu
    assert tasks.recover() == 1
    assert state(running)["state"] == "interrupted" and state(waiting)["state"] == "queued"
    assert "unterbrochen" in admin.get(URL).text and tasks.run_job(running) is None   # wird nicht von selbst wiederholt
    assert tasks.run_job(waiting) == "done"


def test_wiederkehrendes(monkeypatch):
    calls = []
    monkeypatch.setattr(tasks, "PERIODIC", [
        {"name": "kaputt", "seconds": 10, "func": lambda: 1 / 0, "next": 0.0},
        {"name": "zaehler", "seconds": 60, "func": lambda: calls.append(1), "next": 0.0}])
    assert tasks.run_due(now=100.0) == ["kaputt", "zaehler"] and calls == [1]        # ein Fehler hält die anderen nicht auf
    assert tasks.run_due(now=105.0) == []
    assert tasks.run_due(now=111.0) == ["kaputt"]
    assert tasks.run_due(now=161.0) == ["kaputt", "zaehler"] and calls == [1, 1]


def test_zeitgeber_fuehrt_auftraege_aus(admin, clean, monkeypatch):
    """Der echte Ablauf: Der Zeitgeber läuft, ein Auftrag kommt herein und wird erledigt."""
    monkeypatch.setitem(tasks.HANDLERS, "probe", lambda job, write: write("im Hintergrund") or "fertig geworden")
    assert "Der Zeitgeber läuft nicht" in admin.get(URL).text
    tasks.start()
    try:
        assert tasks.running() and "Der Zeitgeber läuft nicht" not in admin.get(URL).text
        with db.get() as conn:
            job_id = tasks.submit(conn, "probe")
        for _ in range(100):
            if state(job_id)["state"] == "done":
                break
            time.sleep(0.05)
        row = state(job_id)
        assert (row["state"], row["result"], row["log"]) == ("done", "fertig geworden", "im Hintergrund\n")
    finally:
        tasks.stop()
    assert not tasks.running()
