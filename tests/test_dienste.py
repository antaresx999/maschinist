"""Etappe E10, Teil 2: fehlgeschlagene Dienste neu starten – auf Knopfdruck und, je System einschaltbar, von selbst.
Gegen das nachgestellte ssh; kein Test startet irgendwo einen Dienst."""
import json
import subprocess
from pathlib import Path

import pytest

from app import config, db, heal, hosts, ssh, updates

from .test_hosts import calls, page, server, state      # noqa: F401 (calls ist eine Fixture)
from .test_meldungen import gotify, gotify_channel      # noqa: F401 (gotify ist eine Fixture)

UNIT = "muster-dienst.service"
STATIC = Path(__file__).parent.parent / "app" / "static"


@pytest.fixture
def remote(tmp_path, monkeypatch):
    path = tmp_path / "server.json"
    monkeypatch.setenv("FAKE_SSH_STATE", str(path))
    return path


def audits(count):
    with db.get() as conn:
        return [(r["action"], r["username"], r["ok"], r["detail"]) for r in
                db.all_(conn, "SELECT action, username, ok, detail FROM audit ORDER BY id DESC LIMIT ?", (count,))][::-1]


def switch_on(admin, sid, on=True):
    data = {"csrf": admin.csrf, "action": "save", "name": "Server Linux", "address": "192.0.2.21", "watch_form": "1"}
    if on:
        data["auto_restart"] = "1"
    assert admin.post(page(sid), data=data, follow_redirects=False).status_code == 303


def test_dienst_von_hand_neu_starten(admin, clean, remote, monkeypatch, calls, make_user):      # noqa: F811
    sid = server(admin)
    assert "Kein Dienst ist fehlgeschlagen." in admin.get("/systeme/{}".format(sid)).text
    monkeypatch.setenv("FAKE_SSH_FAILED", "1")
    hosts.poll(sid, force=True)
    html = admin.get("/systeme/{}".format(sid)).text
    assert UNIT in html and "/systeme/{}/dienst".format(sid) in html and ">Neu starten<" in html
    r = admin.post("/systeme/{}/dienst".format(sid), data={"csrf": admin.csrf, "unit": UNIT}, follow_redirects=True)
    assert "Der Dienst muster-dienst.service läuft wieder." in r.text and "Kein Dienst ist fehlgeschlagen." in r.text
    assert "192.0.2.21 dienst " + UNIT in calls.read_text() and json.loads(remote.read_text())["restarted"] == [UNIT]
    assert audits(1) == [("host_service", "admin", 1, UNIT)]
    # ein Dienst, der nicht fehlgeschlagen ist, wird nicht angefasst: Das Programm auf dem Server lehnt es ab
    r = admin.post("/systeme/{}/dienst".format(sid), data={"csrf": admin.csrf, "unit": "ssh.service"}, follow_redirects=True)
    assert "Das ging nicht:" in r.text and "ist nicht fehlgeschlagen" in r.text and audits(1)[0][:3] == ("host_service", "admin", 0)
    # was kein Dienst ist, geht gar nicht erst an den Server
    before = calls.read_text()
    for bad in ("", "muster-dienst", "muster.timer", "-x.service", "a b.service", "a;id.service", "$(id).service"):
        assert admin.post("/systeme/{}/dienst".format(sid), data={"csrf": admin.csrf, "unit": bad}).status_code == 400
        with pytest.raises(ValueError):
            updates.restart_unit(sid, bad)
    assert calls.read_text() == before
    # der Dienst fällt beim Neustart wieder um
    remote.unlink()
    monkeypatch.setenv("FAKE_SSH_STUBBORN", "1")
    hosts.poll(sid, force=True)
    r = admin.post("/systeme/{}/dienst".format(sid), data={"csrf": admin.csrf, "unit": UNIT}, follow_redirects=True)
    assert "Das ging nicht:" in r.text and "control process exited" in r.text and UNIT in r.text
    # Rechte: lesen sieht die Dienste ohne Knopf
    reader = make_user("dienstleserin", {"systeme": 1})
    html = reader.get("/systeme/{}".format(sid)).text
    assert UNIT in html and "/dienst" not in html
    assert reader.post("/systeme/{}/dienst".format(sid), data={"csrf": reader.csrf, "unit": UNIT}).status_code == 403
    assert admin.post("/systeme/{}/dienst".format(sid), data={"csrf": "falsch", "unit": UNIT}).status_code == 400
    # die ältere Fassung von maschinist-pflegen kennt den Auftrag nicht: kein Knopf, ein Hinweis
    monkeypatch.setenv("FAKE_SSH_PFLEGEN", "3")
    hosts.poll(sid, force=True)
    entry = state(sid)
    assert entry["can_clean"] and not entry["can_restart"] and entry["pflegen_old"]
    html = admin.get("/systeme/{}".format(sid)).text
    assert "/dienst" not in html and "Dienste neu starten kann erst die neuere Fassung" in html
    assert admin.post("/systeme/{}/dienst".format(sid), data={"csrf": admin.csrf, "unit": UNIT}).status_code == 400


def test_dienst_von_selbst_neu_starten(admin, clean, remote, monkeypatch, calls, gotify):      # noqa: F811
    sid = server(admin)
    gotify_channel(admin, gotify)
    monkeypatch.setenv("FAKE_SSH_FAILED", "1")
    # ab Werk aus: Maschinist sieht den fehlgeschlagenen Dienst und rührt ihn nicht an
    assert state(sid)["auto_restart"] == 0
    for _ in range(3):
        hosts.poll(sid)
    assert " dienst " not in calls.read_text() and state(sid)["data"]["failed"] == [UNIT]
    html = admin.get(page(sid)).text
    assert "Fehlgeschlagene Dienste von selbst neu starten" in html and "Andere Eingriffe löst Maschinist nie von selbst aus." in html
    # eingeschaltet: Bei der nächsten Abfrage nach der Uhr startet er neu – einmal
    switch_on(admin, sid)
    assert state(sid)["auto_restart"] == 1
    assert "startet Maschinist auf diesem Server von selbst neu" in admin.get("/systeme/{}".format(sid)).text
    hosts.poll(sid, force=True)
    assert " dienst " not in calls.read_text()                       # «Jetzt abfragen» löst nichts aus
    hosts.poll(sid)
    assert calls.read_text().count(" dienst " + UNIT) == 1
    assert audits(1) == [("host_service_auto", "", 1, UNIT + " (1/3)")]
    assert gotify.messages == [{"title": "[Maschinist] Dienst neu gestartet: muster-dienst.service auf Server Linux", "priority": 2,
                                "message": "Maschinist hat es von selbst versucht (Versuch 1 von 3 in 24 Stunden)."}]
    hosts.poll(sid)
    assert state(sid)["data"]["failed"] == [] and calls.read_text().count(" dienst ") == 1
    html = admin.get("/systeme/{}".format(sid)).text
    assert "Von selbst neu gestartet" in html and ">gelungen<" in html

    # ein Dienst, der immer wieder umfällt: höchstens einmal in der Stunde und dreimal am Tag
    remote.unlink()
    monkeypatch.setenv("FAKE_SSH_STUBBORN", "1")
    with db.get() as conn:
        conn.execute("DELETE FROM auto_actions")
    hosts.poll(sid)                                                    # liest: fehlgeschlagen …
    assert calls.read_text().count(" dienst ") == 2 and audits(1)[0][:3] == ("host_service_auto", "", 0)
    assert gotify.messages[-1]["title"] == "[Maschinist] Dienst liess sich nicht neu starten: muster-dienst.service auf Server Linux"
    assert gotify.messages[-1]["priority"] == 8 and "control process exited" in gotify.messages[-1]["message"]
    for _ in range(3):                                                 # … und innerhalb der Stunde nicht noch einmal
        hosts.poll(sid)
    assert calls.read_text().count(" dienst ") == 2
    with db.get() as conn:                                             # eine Stunde später: der zweite, dann der dritte Versuch
        conn.execute("UPDATE auto_actions SET at=datetime(at, '-61 minutes')")
    hosts.poll(sid)
    with db.get() as conn:
        conn.execute("UPDATE auto_actions SET at=datetime(at, '-61 minutes')")
    hosts.poll(sid)
    assert calls.read_text().count(" dienst ") == 4 and audits(1)[0][3].startswith(UNIT + " (3/3)")
    assert "letzte Versuch für heute" in gotify.messages[-1]["message"]
    with db.get() as conn:                                             # danach ist für heute Schluss
        conn.execute("UPDATE auto_actions SET at=datetime(at, '-61 minutes')")
        assert heal.due(conn, sid, [UNIT]) == []
    hosts.poll(sid)
    assert calls.read_text().count(" dienst ") == 4
    with db.get() as conn:                                             # am nächsten Tag wieder
        conn.execute("UPDATE auto_actions SET at=datetime(at, '-1 day')")
        assert heal.due(conn, sid, [UNIT, "nicht ein dienst", "x.timer"][:1]) == [(UNIT, 1)]
        conn.execute("UPDATE auto_actions SET at=datetime('now')")

    # während einer Wartung nichts; ausgeschaltet nichts
    with db.get() as conn:
        conn.execute("DELETE FROM auto_actions")
        conn.execute("UPDATE systems SET maintenance_until=datetime('now', '+1 hour') WHERE id=?", (sid,))
    hosts.poll(sid)
    assert calls.read_text().count(" dienst ") == 4
    with db.get() as conn:
        conn.execute("UPDATE systems SET maintenance_until=NULL WHERE id=?", (sid,))
    switch_on(admin, sid, on=False)
    hosts.poll(sid)
    assert calls.read_text().count(" dienst ") == 4 and state(sid)["auto_restart"] == 0
    # mit der älteren Fassung des Programms auf dem Server ebenfalls nichts – mit einem Hinweis
    switch_on(admin, sid)
    monkeypatch.setenv("FAKE_SSH_PFLEGEN", "3")
    hosts.poll(sid)
    hosts.poll(sid)
    assert calls.read_text().count(" dienst ") == 4
    assert "Dafür fehlt hier noch die neuere Fassung" in admin.get("/systeme/{}".format(sid)).text


def test_grenzen(clean):
    assert (heal.PAUSE, heal.PER_DAY, heal.PER_ROUND) == (3600, 3, 3)
    with db.get() as conn:
        conn.execute("INSERT INTO systems (id, name) VALUES (1, 'Grenzen')")
        units = ["a{}.service".format(n) for n in range(5)]
        assert heal.due(conn, 1, units) == [("a0.service", 1), ("a1.service", 1), ("a2.service", 1)]      # höchstens drei je Runde
    assert ssh.UNIT.fullmatch("user@1000.service") and not ssh.UNIT.fullmatch("x.mount") and not ssh.UNIT.fullmatch("-x.service")


def test_schritt_12_mit_vorhandenen_zeilen(tmp_path, monkeypatch):
    """Schritt 12 ergänzt bei den Systemen den Schalter für den Neustart von selbst – ab Werk aus, auch bei Systemen,
    die es schon gab. Geprüft über db.init an einer Datenbank auf dem Stand von Schritt 11."""
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "alt.db")
    with monkeypatch.context() as patch:
        patch.setattr(db, "MIGRATIONS", db.MIGRATIONS[:11])
        db.init()
    with db.get() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 11
        conn.execute("INSERT INTO systems (id, name, watch_ping) VALUES (1, 'Altbestand', 1)")
    db.init()
    with db.get() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == len(db.MIGRATIONS) >= 12
        row = conn.execute("SELECT name, watch_ping, auto_restart FROM systems").fetchone()
        assert tuple(row) == ("Altbestand", 1, 0) and conn.execute("SELECT COUNT(*) FROM auto_actions").fetchone()[0] == 0


def test_skripte_dienst():
    gate, root = STATIC / "maschinist-lesen.sh", STATIC / "maschinist-pflegen.sh"
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
    for verb in ("dienst muster.service", "dienst user@1000.service", "dienst a-b_c.d:e.service"):
        out = subprocess.run(["sh", str(gate)], capture_output=True, text=True, env=dict(env, SSH_ORIGINAL_COMMAND=verb))
        assert out.returncode == ssh.LOCKED, verb               # erlaubt – hier nur nicht freigegeben
    for verb in ("dienst", "dienst muster", "dienst muster.timer", "dienst -x.service", "dienst a b.service", "dienst a;id.service",
                 "dienst $(id).service", "dienst ../x.service", "dienst .service"):
        out = subprocess.run(["sh", str(gate)], capture_output=True, text=True, env=dict(env, SSH_ORIGINAL_COMMAND=verb))
        assert out.returncode == 64 and out.stdout == "", verb
    text = root.read_text(encoding="utf-8")
    assert "systemctl is-failed --quiet" in text and "nicht fehlgeschlagen" in text and hosts.PFLEGEN_VERSION >= hosts.RESTART_SINCE == 4
    assert config.DEFAULT_LANG
