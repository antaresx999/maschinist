"""Etappe E8, Teil 1: Updates für Linux – gegen ein nachgestelltes ssh (tests/fake_ssh.py). Kein Test spielt irgendwo
etwas ein. Die beiden Skripte für den Server laufen hier nur so weit, wie es ohne Root-Rechte geht; mit Root-Rechten
prüft sie das CI an einem echten Linux."""
import json
import os
import subprocess
from pathlib import Path

import pytest

from app import db, hosts, ssh, tasks, updates

from .fake_ssh import RUN_ID, RUN_LOG
from .test_hosts import calls, page, server, state      # noqa: F401 (calls ist eine Fixture)

STATIC = Path(__file__).parent.parent / "app" / "static"


@pytest.fixture
def remote(tmp_path, monkeypatch):
    """Der nachgestellte Server merkt sich seinen Update-Lauf; Maschinist fragt ohne Pause nach."""
    path = tmp_path / "server.json"
    monkeypatch.setenv("FAKE_SSH_STATE", str(path))
    monkeypatch.setattr(updates, "POLL", 0)
    return path


def act(client, sid, art, name):
    return client.post("/systeme/{}/eingriff".format(sid), data={"csrf": client.csrf, "art": art, "name": name}, follow_redirects=False)


def last_audit(count=1):
    with db.get() as conn:
        return [(r["action"], r["ok"], r["detail"]) for r in db.all_(conn, "SELECT action, ok, detail FROM audit ORDER BY id DESC LIMIT ?", (count,))]


def job_of(job_id):
    with db.get() as conn:
        return tasks.job(conn, job_id)


def test_antwort_lesen():
    head, output = updates.parse_reply("maschinist-lesen 3 stand\nauftrag=20261213-120000\nlaeuft=1\nbis=20\ngesamt=44\n[ausgabe]\n"
                                       "Zeile 1\n[Working] 12%\n[ende]\n", "stand")
    assert head == {"auftrag": "20261213-120000", "laeuft": "1", "bis": "20", "gesamt": "44"} and output == "Zeile 1\n[Working] 12%"
    assert updates.parse_reply("maschinist-lesen 3 einspielen\nauftrag=1\nneu=1\n[ende]\n", "einspielen") == ({"auftrag": "1", "neu": "1"}, "")
    assert updates.parse_reply("maschinist-lesen 3 stand\nauftrag=1\nbis=0\ngesamt=0\n[ausgabe]\n\n[ende]\n", "stand")[1] == ""
    # eine Ausgabe, in der selbst «[ende]» oder «[ausgabe]» vorkommt, bleibt, wie sie ist
    assert updates.parse_reply("maschinist-lesen 3 stand\nbis=9\n[ausgabe]\n[ende]\n[ausgabe]\nx\n[ende]\n", "stand")[1] == "[ende]\n[ausgabe]\nx"
    for bad in ("", "maschinist-lesen 3 lesen\n[ende]\n", "maschinist-lesen 3 stand\nauftrag=1\n", "bash: stand: not found\n"):
        with pytest.raises(ssh.SshError) as info:
            updates.parse_reply(bad, "stand")
        assert info.value.cause == "script"
    # Stücke, die mitten in einem Zeichen enden, fügen sich wieder zu ganzen Zeichen
    raw = "Größe nötig\n".encode("utf-8")
    parts = [raw[:3].decode("utf-8", "surrogateescape"), raw[3:].decode("utf-8", "surrogateescape")]
    assert ssh.whole("".join(parts)) == "Größe nötig\n" and ssh.whole(b"\xff x".decode("utf-8", "surrogateescape")) == "� x"
    assert len(updates.script_hash()) == 64


def test_freigabe_einrichten(admin, clean, monkeypatch):
    sid = server(admin)
    html = admin.get(page(sid)).text
    # die Befehle für den Server: sudo-Regel für genau ein Programm, mit Prüfsumme
    assert "4. Einspielen freigeben (wahlweise)" in html and ">freigegeben<" in html
    assert "maschinist ALL=(root) NOPASSWD: /usr/local/sbin/maschinist-pflegen" in html and "visudo -cf /etc/sudoers.d/maschinist" in html
    assert 'echo "{}  /usr/local/sbin/maschinist-pflegen" | sha256sum -c -'.format(updates.script_hash()) in html
    assert "curl -fsS http://testserver/static/maschinist-pflegen.sh -o /usr/local/sbin/maschinist-pflegen" in html
    html = admin.get("/systeme/{}".format(sid)).text
    assert "Alle Updates einspielen (4)" in html and "Nur Sicherheitsupdates einspielen (2)" in html and "Paketlisten neu laden" in html
    assert "Server neu starten" in html
    # ohne Freigabe kann Maschinist nur lesen
    monkeypatch.setenv("FAKE_SSH_LOCKED", "1")
    assert hosts.poll(sid, force=True) is True and not state(sid)["can_update"]
    assert ">nicht freigegeben<" in admin.get(page(sid)).text
    html = admin.get("/systeme/{}".format(sid)).text
    assert "ist das Einspielen nicht freigegeben" in html and "/eingriff" not in html and "/listen" not in html
    assert admin.get("/systeme/{}/eingriff?art=alles".format(sid)).status_code == 404
    assert act(admin, sid, "alles", "Server Linux").status_code == 400
    r = admin.post("/systeme/{}/listen".format(sid), data={"csrf": admin.csrf}, follow_redirects=True)
    assert "Das ging nicht: Auf diesem Server ist das Einspielen nicht freigegeben: Das Programm «maschinist-pflegen» oder die sudo-Regel dazu fehlt." in r.text
    assert last_audit()[0][:2] == ("host_lists", 0)


def test_paketlisten_neu_laden(admin, clean, calls):      # noqa: F811
    sid = server(admin)
    calls.write_text("")
    r = admin.post("/systeme/{}/listen".format(sid), data={"csrf": admin.csrf}, follow_redirects=True)
    assert "Die Paketlisten sind neu geladen" in r.text and last_audit() == [("host_lists", 1, "")]
    assert [line.rsplit(" ", 1)[1] for line in calls.read_text().splitlines()] == ["listen", "lesen", "updates"]      # danach neu gelesen


def test_updates_einspielen(admin, clean, remote, calls):      # noqa: F811
    sid = server(admin)
    r = admin.get("/systeme/{}/eingriff?art=alles".format(sid))
    assert r.status_code == 200 and "Alle Updates einspielen: Server Linux" in r.text and "dist-upgrade" in r.text
    assert admin.get("/systeme/{}/eingriff?art=formatieren".format(sid)).status_code == 404
    # ohne den eingetippten Namen des Systems geht nichts hinaus
    r = act(admin, sid, "alles", "Server Linus")
    assert r.status_code == 400 and "stimmt nicht" in r.text
    with db.get() as conn:
        assert updates.pending(conn, sid) is None and conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 0
    calls.write_text("")
    r = act(admin, sid, "alles", " server linux ")
    job_id = int(r.headers["location"].rsplit("/", 1)[1])
    assert r.status_code == 303 and r.headers["location"] == "/systeme/{}/lauf/{}".format(sid, job_id)
    assert last_audit() == [("host_update", 1, "alles")] and calls.read_text() == ""        # der Auftrag wartet auf den Zeitgeber
    assert act(admin, sid, "sicherheit", "Server Linux").headers["location"].endswith("/lauf/{}".format(job_id))      # nie zwei zugleich
    html = admin.get("/systeme/{}/lauf/{}".format(sid, job_id)).text
    assert 'http-equiv="refresh" content="3"' in html and "wartet" in html and "Der Zeitgeber von Maschinist steht" in html

    assert tasks.run_job(job_id) == "done"
    job = job_of(job_id)
    expected = RUN_LOG.format(rc=0)
    # die Ausgabe von apt steht vollständig da – Zeile für Zeile, auch wo ein Stück mitten in einem Zeichen endete
    assert job["log"] == "Lauf {} auf dem Server gestartet.\n".format(RUN_ID) + expected and "nötig" in job["log"] and "Größe" in job["log"]
    assert job["result"] == "Fertig. Ein Neustart ist nötig." and (job["title"], job["system_name"]) == ("alles", "Server Linux")
    verbs = [line.split(" -- 192.0.2.21 ", 1)[1] for line in calls.read_text().splitlines()]
    assert verbs[0] == "einspielen alles" and verbs[1] == "stand 0" and verbs[2] == "stand 97" and verbs[-2:] == ["lesen", "updates"]
    assert json.loads(remote.read_text())["mode"] == "alles"
    entry = state(sid)
    assert entry["n_updates"] == 0 and entry["data"]["os"]["reboot"] is True      # danach neu gelesen
    html = admin.get("/systeme/{}/lauf/{}".format(sid, job_id)).text
    assert "http-equiv" not in html and "Setting up libmuster3" in html and "fertig" in html and "Zurück zum Server" in html
    html = admin.get("/systeme/{}".format(sid)).text
    assert "Letzte Läufe" in html and "/systeme/{}/lauf/{}".format(sid, job_id) in html and "alle Updates" in html
    assert admin.get("/systeme/{}/lauf/9999".format(sid)).status_code == 404
    other = server(admin, "Server Zwei")
    assert admin.get("/systeme/{}/lauf/{}".format(other, job_id)).status_code == 404       # ein Lauf gehört zu seinem System


def test_lauf_scheitert_oder_bricht_ab(admin, clean, remote, monkeypatch):
    sid = server(admin)
    job = lambda: int(act(admin, sid, "sicherheit", "Server Linux").headers["location"].rsplit("/", 1)[1])      # noqa: E731
    # apt meldet einen Fehler: Der Auftrag scheitert, die Ausgabe steht da
    monkeypatch.setenv("FAKE_SSH_RC", "100")
    first = job()
    assert tasks.run_job(first) == "failed"
    assert "Rückgabe 100" in job_of(first)["result"] and "== Fertig, Rückgabe 100" in job_of(first)["log"]
    assert state(sid)["n_updates"] == 4
    monkeypatch.delenv("FAKE_SSH_RC")
    # die Verbindung bricht zwischendurch ab (der SSH-Dienst wird erneuert): Der Lauf geht weiter, Maschinist bleibt dran
    remote.unlink()
    monkeypatch.setenv("FAKE_SSH_FLAKY", "1")
    second = job()
    assert tasks.run_job(second) == "done" and job_of(second)["log"].endswith(RUN_LOG.format(rc=0))
    monkeypatch.delenv("FAKE_SSH_FLAKY")
    # der Server bleibt stumm: Nach der Geduld gibt Maschinist auf und sagt, dass der Lauf dort vielleicht weiterlief
    remote.unlink()
    monkeypatch.setattr(updates, "PATIENCE", -1)
    third = job()
    real = updates.call

    def silent(system_id, verb, *args, **kw):
        if verb == "stand":
            raise ssh.SshError("ssh: connect to host 192.0.2.21 port 22: Connection refused", "silent")
        return real(system_id, verb, *args, **kw)

    monkeypatch.setattr(updates, "call", silent)
    assert tasks.run_job(third) == "failed" and "antwortet seit einer Viertelstunde nicht mehr" in job_of(third)["result"]
    monkeypatch.undo()
    # nicht freigegeben, oder der Zugang ist weg
    monkeypatch.setattr(updates, "POLL", 0)
    with db.get() as conn:
        fourth = tasks.submit(conn, updates.KIND, title="alles", system_id=sid, params={"mode": "alles"})
    monkeypatch.setenv("FAKE_SSH_LOCKED", "1")
    assert tasks.run_job(fourth) == "failed" and job_of(fourth)["result"].startswith("Auf diesem Server ist das Einspielen nicht freigegeben:")
    admin.post(page(sid), data={"csrf": admin.csrf, "action": "access_delete", "kind": "ssh"})
    with db.get() as conn:
        fifth = tasks.submit(conn, updates.KIND, title="alles", system_id=sid, params={"mode": "alles"})
    assert tasks.run_job(fifth) == "failed" and "keinen Zugang über SSH mehr" in job_of(fifth)["result"]


def test_neustart(admin, clean, remote):
    sid = server(admin)
    r = admin.get("/systeme/{}/eingriff?art=neustart".format(sid))
    assert "Server neu starten: Server Linux" in r.text and "Container und virtuellen Maschinen" in r.text
    assert act(admin, sid, "neustart", "").status_code == 400 and not remote.exists()         # nichts gesendet
    # solange ein Update läuft, lehnt der Server den Neustart ab
    job_id = int(act(admin, sid, "alles", "Server Linux").headers["location"].rsplit("/", 1)[1])
    updates.call(sid, "einspielen", "alles")
    r = admin.post("/systeme/{}/eingriff".format(sid), data={"csrf": admin.csrf, "art": "neustart", "name": "Server Linux"}, follow_redirects=True)
    assert "Das ging nicht: Auf dem Server läuft gerade ein Update." in r.text and last_audit()[0][:2] == ("host_reboot", 0)
    assert tasks.run_job(job_id) == "done" and state(sid)["data"]["os"]["reboot"] is True
    r = admin.post("/systeme/{}/eingriff".format(sid), data={"csrf": admin.csrf, "art": "neustart", "name": "Server Linux"}, follow_redirects=True)
    assert "Der Server startet neu" in r.text and last_audit() == [("host_reboot", 1, "")]
    assert json.loads(remote.read_text())["rebooted"] is True
    assert hosts.poll(sid, force=True) is True and state(sid)["data"]["os"]["reboot"] is False and state(sid)["data"]["os"]["uptime"] == 60


def test_vollstaendig_einspielen(admin, clean, remote, monkeypatch):
    """Was apt zurückhält, weil dafür andere Pakete weichen müssten, lässt «alles» liegen; «voll» nimmt es mit."""
    monkeypatch.setenv("FAKE_SSH_KEPT", "1")
    sid = server(admin)
    entry = state(sid)
    assert (entry["n_updates"], entry["n_kept"], entry["can_full"], entry["pflegen_old"]) == (4, 1, True, False)
    html = admin.get("/systeme/{}".format(sid)).text
    assert "zurückgehalten" in html and "1 davon hält apt zurück" in html and "Vollständig einspielen (1)" in html
    first = int(act(admin, sid, "alles", "Server Linux").headers["location"].rsplit("/", 1)[1])
    assert tasks.run_job(first) == "done"
    entry = state(sid)
    assert (entry["n_updates"], entry["n_kept"]) == (1, 1) and [p["name"] for p in entry["packages"]] == ["muster-werkzeug"]
    r = admin.get("/systeme/{}/eingriff?art=voll".format(sid))
    assert "Vollständig einspielen: Server Linux" in r.text and "dist-upgrade" in r.text and "davon zurückgehalten: 1" in r.text
    second = int(act(admin, sid, "voll", "Server Linux").headers["location"].rsplit("/", 1)[1])
    assert second != first and tasks.run_job(second) == "done" and json.loads(remote.read_text())["mode"] == "voll"
    assert state(sid)["n_updates"] == 0 and last_audit(4)[0][:2] == ("host_update", 1)
    html = admin.get("/systeme/{}".format(sid)).text
    assert "Vollständig einspielen" not in html and "vollständig" in html           # kein Knopf mehr; der Lauf steht in der Liste

    # auf dem Server liegt noch die erste Fassung von maschinist-pflegen: Sie kennt «voll» nicht
    remote.unlink()
    monkeypatch.setenv("FAKE_SSH_PFLEGEN", "1")
    assert hosts.poll(sid, force=True) is True
    entry = state(sid)
    assert entry["can_update"] and not entry["can_full"] and entry["pflegen_old"] and entry["n_kept"] == 1
    html = admin.get("/systeme/{}".format(sid)).text
    assert "Vollständig einspielen (" not in html and "kennt erst die neuere Fassung" in html and "ältere Fassung von «maschinist-pflegen»" in html
    assert admin.get("/systeme/{}/eingriff?art=voll".format(sid)).status_code == 404
    assert act(admin, sid, "voll", "Server Linux").status_code == 400
    assert "Führe die Befehle unten noch einmal aus" in admin.get(page(sid)).text
    # eine Lesung von früher (0.11.0) vermerkt die Freigabe noch als ja/nein: Sie gilt als erste Fassung
    with db.get() as conn:
        raw = json.loads(conn.execute("SELECT data FROM host_state WHERE system_id=?", (sid,)).fetchone()[0])
        raw["os"]["pflegen"] = True
        conn.execute("UPDATE host_state SET data=? WHERE system_id=?", (json.dumps(raw), sid))
    assert state(sid)["can_update"] and not state(sid)["can_full"]


def test_aufraeumen(admin, clean, remote, monkeypatch):
    """Nach jedem gelungenen Lauf räumt der Server auf; «Aufräumen» tut nur das."""
    monkeypatch.setenv("FAKE_SSH_UNUSED", "1")
    sid = server(admin)
    entry = state(sid)
    assert entry["unused"] == ["libmuster2", "linux-image-muster-alt"] and entry["n_unused"] == 2 and entry["can_clean"]
    html = admin.get("/systeme/{}".format(sid)).text
    assert "2 Pakete braucht niemand mehr" in html and "Aufräumen (2)" in html and "Nach jedem gelungenen Einspielen räumt der Server auf" in html
    r = admin.get("/systeme/{}/eingriff?art=aufraeumen".format(sid))
    assert "Aufräumen: Server Linux" in r.text and "autoremove" in r.text and "Eingespielt wird nichts" in r.text
    job_id = int(act(admin, sid, "aufraeumen", "Server Linux").headers["location"].rsplit("/", 1)[1])
    assert tasks.run_job(job_id) == "done" and json.loads(remote.read_text())["mode"] == "aufraeumen"
    assert "== Aufräumen: Pakete entfernen, die niemand mehr braucht (autoremove)" in job_of(job_id)["log"]
    entry = state(sid)
    assert entry["n_unused"] == 0 and entry["n_updates"] == 4               # aufgeräumt; eingespielt wurde nichts
    html = admin.get("/systeme/{}".format(sid)).text
    assert "Aufräumen (" not in html and ">aufräumen<" in html
    # auch ein gewöhnlicher Lauf räumt auf
    remote.unlink()
    assert hosts.poll(sid, force=True) is True and state(sid)["n_unused"] == 2
    job_id = int(act(admin, sid, "alles", "Server Linux").headers["location"].rsplit("/", 1)[1])
    assert tasks.run_job(job_id) == "done" and (state(sid)["n_unused"], state(sid)["n_updates"]) == (0, 0)

    # die zweite Fassung von maschinist-pflegen räumt nicht auf und kennt den Auftrag nicht
    remote.unlink()
    monkeypatch.setenv("FAKE_SSH_PFLEGEN", "2")
    assert hosts.poll(sid, force=True) is True
    entry = state(sid)
    assert entry["can_full"] and not entry["can_clean"] and entry["pflegen_old"] and entry["n_unused"] == 2
    html = admin.get("/systeme/{}".format(sid)).text
    assert "Aufräumen (" not in html and "Gesperrte Pakete" not in html and "ältere Fassung von «maschinist-pflegen»" in html
    assert admin.get("/systeme/{}/eingriff?art=aufraeumen".format(sid)).status_code == 404
    assert act(admin, sid, "aufraeumen", "Server Linux").status_code == 400
    r = admin.post("/systeme/{}/sperre".format(sid), data={"csrf": admin.csrf, "paket": "libmuster3", "an": "1"})
    assert r.status_code == 400


def test_pakete_sperren(admin, clean, remote, calls):      # noqa: F811
    """Ein gesperrtes Paket spielt kein Lauf ein."""
    sid = server(admin)

    def hold(package, on=True):
        return admin.post("/systeme/{}/sperre".format(sid), data={"csrf": admin.csrf, "paket": package, "an": "1" if on else "0"},
                          follow_redirects=True)

    html = admin.get("/systeme/{}".format(sid)).text
    assert "Gesperrte Pakete" in html and html.count(">Sperren<") == 5          # je ausstehendes Paket und im Formular
    r = hold("muster-werkzeug")
    assert "Das Paket muster-werkzeug ist gesperrt." in r.text and last_audit()[0] == ("host_hold", 1, "muster-werkzeug")
    assert "192.0.2.21 sperren muster-werkzeug" in calls.read_text()
    entry = state(sid)
    assert entry["held"] == ["muster-werkzeug"] and (entry["n_updates"], entry["n_held"], entry["n_open"], entry["n_kept"]) == (4, 1, 3, 0)
    assert [p["name"] for p in entry["packages"] if p["held"]] == ["muster-werkzeug"]
    assert ">gesperrt<" in r.text and "Alle Updates einspielen (3)" in r.text and "1 der ausstehenden Updates sind gesperrt" in r.text
    assert r.text.count(">Sperre aufheben<") == 2                                # in der Liste der Updates und bei den gesperrten
    # auch ein Paket, für das gerade nichts aussteht
    assert "gesperrt" in hold("anderes-paket").text and state(sid)["held"] == ["anderes-paket", "muster-werkzeug"]
    assert state(sid)["n_held"] == 1
    # ein Lauf lässt das gesperrte liegen
    job_id = int(act(admin, sid, "alles", "Server Linux").headers["location"].rsplit("/", 1)[1])
    assert tasks.run_job(job_id) == "done"
    entry = state(sid)
    assert [p["name"] for p in entry["packages"]] == ["muster-werkzeug"] and entry["n_open"] == 0
    html = admin.get("/systeme/{}".format(sid)).text
    assert "Alle Updates einspielen<" in html and "Vollständig einspielen" not in html
    # Sperre aufheben
    r = hold("muster-werkzeug", on=False)
    assert "Die Sperre von muster-werkzeug ist aufgehoben." in r.text and last_audit()[0] == ("host_unhold", 1, "muster-werkzeug")
    assert state(sid)["held"] == ["anderes-paket"] and state(sid)["n_held"] == 0
    # was kein Name eines Pakets ist, geht gar nicht erst an den Server
    before = calls.read_text()
    for bad in ("", "Gross", "-y", "a b", "nano;id", "$(id)", "x" * 101):
        assert "kein Name eines Pakets" in hold(bad).text or bad == "Gross"
    assert calls.read_text().count(" sperren ") == before.count(" sperren ") + 1        # «Gross» wird klein geschrieben und gilt
    assert "gross" in state(sid)["held"]
    with pytest.raises(ValueError):
        updates.hold(sid, "a b", True)


def test_rechte(admin, clean, make_user, remote):
    sid = server(admin)
    job_id = int(act(admin, sid, "alles", "Server Linux").headers["location"].rsplit("/", 1)[1])
    reader, nobody = make_user("updateleserin", {"systeme": 1}), make_user("ohneupdates", {"ipmi": 2})
    html = reader.get("/systeme/{}".format(sid)).text
    assert "Ausstehende Updates" in html and "/eingriff" not in html and "/listen" not in html      # sie sieht, was ansteht – ohne Knöpfe
    assert reader.get("/systeme/{}/lauf/{}".format(sid, job_id)).status_code == 200                  # und darf einem Lauf zusehen
    for client in (reader, nobody):
        assert client.post("/systeme/{}/listen".format(sid), data={"csrf": client.csrf}).status_code == 403
        assert client.get("/systeme/{}/eingriff?art=alles".format(sid)).status_code == 403
        assert act(client, sid, "neustart", "Server Linux").status_code == 403
        assert client.post("/systeme/{}/sperre".format(sid), data={"csrf": client.csrf, "paket": "libmuster3", "an": "1"}).status_code == 403
    assert nobody.get("/systeme/{}/lauf/{}".format(sid, job_id)).status_code == 403
    assert not remote.exists() and admin.post("/systeme/{}/listen".format(sid), data={"csrf": "falsch"}).status_code == 400
    writer = make_user("updateschreiberin", {"systeme": 2})
    assert "/systeme/{}/eingriff?art=alles".format(sid) in writer.get("/systeme/{}".format(sid)).text
    assert act(writer, sid, "alles", "Server Linux").headers["location"].endswith("/lauf/{}".format(job_id))


# --------------------------------------------------------------------------- #
# Die Skripte auf dem Server – so weit es ohne Root-Rechte geht
# --------------------------------------------------------------------------- #

def test_skripte_ohne_freigabe():
    gate, root = STATIC / "maschinist-lesen.sh", STATIC / "maschinist-pflegen.sh"
    assert subprocess.run(["sh", "-n", str(root)]).returncode == 0
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
    # ohne Freigabe (hier liegt kein maschinist-pflegen) weist der Torwächter alles ab, was etwas ändert
    for verb in ("listen", "einspielen alles", "einspielen sicherheit", "einspielen voll", "einspielen aufraeumen", "stand 0", "neustart",
                 "sperren nano", "entsperren libmuster3:arm64", "sperren g++-13"):
        out = subprocess.run(["sh", str(gate)], capture_output=True, text=True, env=dict(env, SSH_ORIGINAL_COMMAND=verb))
        assert out.returncode == ssh.LOCKED and out.stdout == "" and "nicht freigegeben" in out.stderr, verb
    out = subprocess.run(["sh", str(gate)], capture_output=True, text=True, env=dict(env, SSH_ORIGINAL_COMMAND="lesen"))
    assert out.returncode == 0 and "\npflegen=0\n" in out.stdout
    if os.geteuid() != 0:           # das Programm mit Root-Rechten tut ohne sie nichts
        out = subprocess.run(["sh", str(root), "einspielen", "alles"], capture_output=True, text=True, env=env)
        assert out.returncode == 77 and "nur als root" in out.stderr
    text = root.read_text(encoding="utf-8")
    assert "--force-confold" in text and "systemd-run" in text and "DEBIAN_FRONTEND=noninteractive" in text
    assert "autoremove" in text and "autoclean" in text and "apt-mark hold" in text
