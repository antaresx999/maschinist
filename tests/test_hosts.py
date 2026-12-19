"""Etappe E7: Linux-Server über SSH lesen – gegen ein nachgestelltes ssh (tests/fake_ssh.py), nie gegen einen echten
Server. Nur das Skript «maschinist-lesen» selbst läuft, wo es kann (unter Linux), wirklich."""
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from app import config, db, hosts, metrics, ssh, vault

from .fake_ssh import HOST_KEY, NEW_KEY, READ, UPDATES
from .test_systeme import add_system

SCRIPT = Path(__file__).parent.parent / "app" / "static" / "maschinist-lesen.sh"


@pytest.fixture
def calls(tmp_path, monkeypatch):
    """Das nachgestellte ssh schreibt jeden Aufruf mit."""
    log = tmp_path / "ssh-aufrufe.txt"
    log.write_text("")
    monkeypatch.setenv("FAKE_SSH_LOG", str(log))
    return log


def page(sid):
    return "/admin/systeme/{}".format(sid)


def add_ssh(admin, sid, address="192.0.2.21", username="maschinist", **more):
    return admin.post(page(sid), data=dict(more, csrf=admin.csrf, action="access_save", kind="ssh", address=address, username=username),
                      follow_redirects=True)


def step(admin, sid, action, **more):
    return admin.post(page(sid), data=dict(more, csrf=admin.csrf, action=action), follow_redirects=True)


def trust(admin, sid):
    """Schlüssel des Servers abrufen und bestätigen – wie ein Administrator es täte."""
    html = step(admin, sid, "ssh_scan").text
    shown = re.search(r'name="fingerprint" value="(SHA256:[^"]+)"', html).group(1)
    return step(admin, sid, "ssh_trust", fingerprint=shown)


def server(admin, name="Server Linux", **more):
    sid = add_system(admin, name, "192.0.2.21")
    add_ssh(admin, sid, **more)
    trust(admin, sid)
    return sid


def state(sid):
    with db.get() as conn:
        return hosts.state(conn, sid)


def last_audit():
    with db.get() as conn:
        row = db.all_(conn, "SELECT action, ok, detail FROM audit ORDER BY id DESC LIMIT 1")[0]
    return row["action"], row["ok"], row["detail"]


# --------------------------------------------------------------------------- #
# Leser und Schlüssel
# --------------------------------------------------------------------------- #

def test_lesung_lesen():
    data = hosts.parse(READ.format(used=314572800, free=734003200, failed="", reboot=0, uptime=1040220, pflegen=1))
    assert data["os"] == {"name": "Debian GNU/Linux 13 (trixie)", "id": "debian", "kernel": "6.12.48+muster-amd64", "arch": "x86_64",
                          "hostname": "muster1", "uptime": 1040220, "cpus": 8, "reboot": False, "pflegen": 1}
    assert data["load"] == [0.42, 0.37, 0.30] and data["cpu"] == 6.3
    assert data["mem"] == {"total": 32768000, "available": 24576000, "percent": 25.0, "swap": 4096000, "swap_percent": 0.0}
    # der ZFS-Pool zuerst, mit seinem Namen; dann die Dateisysteme nach Einhängepunkt – auch mit Leerzeichen
    assert [d["mount"] for d in data["disks"]] == ["tank", "/", "/boot/efi", "/mnt/ablage mit leerzeichen", "/srv"]
    assert (data["disks"][0]["type"], data["disks"][0]["percent"], data["script"]) == ("zpool", 60.0, 10)
    root = data["disks"][1]
    assert (root["source"], root["type"], root["size"], root["percent"]) == ("/dev/sda2", "ext4", 102400000, 42.1)
    assert data["failed"] == [] and hosts.level_of(data) == ("ok", [])
    # für die Anzeige: Die Dateisysteme im Pool stehen eingeklappt da – ausser einem, das selbst fast voll ist,
    # und ausser der Server nennt gar keine Pools (ältere Fassung des Skripts)
    shown, folded = hosts.split_disks(data["disks"])
    assert [d["mount"] for d in shown] == ["tank", "/", "/boot/efi", "/srv"] and [d["mount"] for d in folded] == ["/mnt/ablage mit leerzeichen"]
    full = [dict(d, percent=93.0) if d["type"] == "zfs" else d for d in data["disks"]]
    assert hosts.split_disks(full) == (full, [])
    without_pool = [d for d in data["disks"] if d["type"] != "zpool"]
    assert hosts.split_disks(without_pool) == (without_pool, []) and hosts.split_disks([]) == ([], [])
    assert hosts.values_of(data) == {"os:load": 0.42, "os:cpu": 6.3, "os:mem": 25.0, "os:swap": 0.0, "os:disk:/": 42.1, "os:disk:/boot/efi": 1.6,
                                     "os:disk:/mnt/ablage mit leerzeichen": 20.0, "os:disk:/srv": 30.0, "os:disk:tank": 60.0}
    assert sorted(hosts.values_of(data, disks=False)) == ["os:cpu", "os:load", "os:mem", "os:swap"]
    bad = hosts.parse(READ.format(used=1027604480, free=20971520, failed="muster-dienst.service\n", reboot=1, uptime=1, pflegen=0))
    assert bad["os"]["reboot"] and hosts.level_of(bad) == ("critical", ["/srv 98 %", "muster-dienst.service"])
    # ein Server ohne Auslagerung, ohne Platten, mit lückenhaften Angaben: kein Absturz, nur leere Werte
    thin = hosts.parse("maschinist-lesen 1 lesen\n[os]\nkernel=6.1\n[mem]\nMemTotal=1000\nSwapTotal=0\nSwapFree=0\n[disk]\nunsinn\n"
                       "/dev/x|ext4|a|b|c|/\n[ende]\n")
    assert thin["mem"]["percent"] is None and thin["mem"]["swap_percent"] is None and thin["disks"] == [] and thin["cpu"] is None
    assert thin["load"] == [None, None, None] and thin["os"]["cpus"] == 1 and hosts.values_of(thin)["os:load"] is None
    # etwas anderes als das Programm von Maschinist, oder eine abgebrochene Antwort
    for text in ("", "Linux muster1 6.12\n", "maschinist-lesen 5 updates\n[ende]\n", READ.format(used=1, free=1, failed="", reboot=0, uptime=1, pflegen=1)[:200]):
        with pytest.raises(ssh.SshError) as info:
            hosts.parse(text)
        assert info.value.cause == "script"


def test_updates_lesen():
    found = hosts.parse_updates(UPDATES)
    assert (found["manager"], found["lists"]) == ("apt", 1797000000)
    assert [(p["name"], p["version"], p["from"], p["security"]) for p in found["packages"]] == [
        ("libmuster3", "3.0.17-1~deb13u2", "3.0.17-1~deb13u1", True), ("muster-werkzeug", "2.41-5", "2.41-4", False),
        ("linux-image-muster", "6.12.57-1", "6.12.48-1", True), ("neues-paket", "1.0-1", "", False)]
    assert hosts.parse_updates("maschinist-lesen 1 updates\n[updates]\nmanager=\n[ende]\n") == {"manager": "", "lists": None, "packages": [], "held": [], "unused": []}
    assert not any(p["kept"] for p in found["packages"])
    # was apt zurückhielte, ist an den Paketen vermerkt
    kept = hosts.parse_updates(UPDATES.replace("[kept]\n", "[kept]\nmuster-werkzeug\nnicht-in-der-liste\n"))
    assert [p["name"] for p in kept["packages"] if p["kept"]] == ["muster-werkzeug"]


def test_schluesselpaar(clean):
    with db.get() as conn:
        private, public = ssh.keypair(conn)
        assert ssh.keypair(conn) == (private, public) and ssh.public_key(conn) == public          # einmal erzeugt, dann dasselbe
        stored = conn.execute("SELECT value FROM settings WHERE key='ssh.private'").fetchone()[0]
    assert private.startswith("-----BEGIN OPENSSH PRIVATE KEY-----") and "OPENSSH" not in stored  # in der Datenbank verschlüsselt
    assert re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68} maschinist", public)
    assert ssh.fingerprint(public).startswith("SHA256:") and ssh.fingerprint("kein Schlüssel") == "" and ssh.fingerprint("ssh-ed25519 %%%") == ""
    if shutil.which("ssh-keygen"):          # derselbe Fingerabdruck, den OpenSSH selbst nennt
        said = subprocess.run(["ssh-keygen", "-lf", "/dev/stdin"], input=public + "\n", capture_output=True, text=True).stdout
        assert ssh.fingerprint(public) in said


# --------------------------------------------------------------------------- #
# Einrichten und lesen
# --------------------------------------------------------------------------- #

def test_einrichten_und_lesen(admin, anon, clean, calls):
    sid = add_system(admin, "Server Linux", "192.0.2.21")
    html = admin.get(page(sid)).text
    assert "SSH (Linux)" in html and 'name="address" value="192.0.2.21"' in html and 'name="username" value="maschinist"' in html
    assert "Noch kein System mit Zugang über SSH" in admin.get("/systeme").text

    r = add_ssh(admin, sid)
    assert "Der Zugang ist gespeichert" in r.text and "noch nicht fertig" in r.text
    with db.get() as conn:
        public = ssh.public_key(conn)
    # die Befehle für den Server: der Benutzer, das Programm von Maschinist, der Schlüssel – gebunden an dieses eine Programm
    assert "useradd --system --create-home --shell /bin/sh maschinist" in r.text
    assert "curl -fsS http://testserver/static/maschinist-lesen.sh -o /usr/local/bin/maschinist-lesen" in r.text
    assert ('command="/usr/local/bin/maschinist-lesen",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty ' + public) in r.text
    assert "PRIVATE KEY" not in r.text
    script = anon.get("/static/maschinist-lesen.sh")            # der Server holt es ohne Anmeldung – es ist nicht geheim
    assert script.status_code == 200 and "SSH_ORIGINAL_COMMAND" in script.text

    # ohne bestätigten Schlüssel des Servers verbindet sich Maschinist nicht
    assert hosts.poll(sid) is False and state(sid)["level"] == "unconfirmed" and calls.read_text() == ""
    assert "Schlüssel nicht bestätigt" in admin.get("/systeme").text
    r = step(admin, sid, "ssh_scan")
    fingerprint = ssh.fingerprint(HOST_KEY)
    assert "Der Server hat seinen Schlüssel genannt" in r.text and fingerprint in r.text and "(ssh-ed25519)" in r.text       # der beste, den er anbietet
    assert "ssh-keygen -lf" in r.text and state(sid)["level"] == "unconfirmed"
    r = step(admin, sid, "ssh_trust", fingerprint="SHA256:einAnderer")
    assert "nicht mehr der zuletzt abgerufene" in r.text and state(sid)["level"] == "unconfirmed"
    r = step(admin, sid, "ssh_trust", fingerprint=fingerprint)
    assert "Die Verbindung steht: Der Server hat geantwortet." in r.text and "Bestätigt:" in r.text and "Zuletzt gelesen" in r.text
    assert last_audit() == ("ssh_trusted", 1, fingerprint)

    entry = state(sid)
    assert (entry["level"], entry["ok"], entry["n_updates"], entry["n_security"], entry["manager"]) == ("ok", 1, 4, 2, "apt")
    # so ruft Maschinist ssh auf: ohne eigene Einstellungen, ohne Passwort, nur mit dem bestätigten Schlüssel des Servers
    lines = calls.read_text().splitlines()
    assert lines[0].startswith("ssh-keyscan -T 10 -p 22 -- 192.0.2.21")
    reads = [line for line in lines if line.startswith("ssh ")]
    assert [line.rsplit(" ", 1)[1] for line in reads] == ["lesen", "updates"]
    for word in ("-T -F /dev/null -i ", "-p 22 -l maschinist", "BatchMode=yes", "StrictHostKeyChecking=yes", "PasswordAuthentication=no",
                 "IdentitiesOnly=yes", "ForwardAgent=no", "-- 192.0.2.21 lesen"):
        assert word in reads[0], word
    assert "PRIVATE" not in calls.read_text()
    assert list(config.RUN_DIR.iterdir()) == []                # die Schlüsseldatei steht nur für die Dauer des Aufrufs da

    html = admin.get("/systeme").text
    assert "Server Linux" in html and "in Ordnung" in html and "0.42" in html and "davon Sicherheit: 2" in html and "60 %" in html and ">tank<" in html     # die vollste Platte: der Pool
    assert "Offene" not in admin.get("/").text and "Updates offen" in admin.get("/").text
    html = admin.get("/systeme/{}".format(sid)).text
    assert "ZFS-Pool" in html and "3.6 TiB" in html and "Dateisysteme in den ZFS-Pools: 1" in html
    assert html.index("Dateisysteme in den ZFS-Pools") < html.rindex("/mnt/ablage mit leerzeichen") and 'data-remember="platten-in-pools"' in html
    for word in ("Debian GNU/Linux 13 (trixie)", "6.12.48+muster-amd64", "muster1", "12 T 0 h 57 min", "bei 8 Prozessoren", "6.3 %",
                 "7.8 GiB von 31.2 GiB", "/mnt/ablage mit leerzeichen", "1000 GiB", "Kein Dienst ist fehlgeschlagen",
                 "libmuster3", "3.0.17-1~deb13u1", "stable-security", "maschinist@192.0.2.21"):
        assert word in html, word
    with db.get() as conn:
        assert "os:disk:/srv" in metrics.metrics(conn, sid) and len(metrics.series(conn, sid, "os:cpu")) == 1
    html = admin.get("/systeme/{}?wert=disk:/srv&zeit=7d".format(sid)).text
    assert '<option value="disk:/srv" selected>Platte /srv</option>' in html and '<option value="7d" selected>' in html
    assert admin.get("/systeme/9999").status_code == 404


def test_updates_seltener_als_die_lesung(admin, clean, calls):
    sid = server(admin)
    calls.write_text("")
    assert hosts.poll(sid) is True and hosts.poll(sid) is True
    assert [line.rsplit(" ", 1)[1] for line in calls.read_text().splitlines()] == ["lesen", "lesen"]      # die Updates sind frisch
    r = admin.post("/systeme/{}".format(sid), data={"csrf": admin.csrf}, follow_redirects=True)           # «Jetzt abfragen» liest alles
    assert "Der Server ist abgefragt." in r.text
    assert [line.rsplit(" ", 1)[1] for line in calls.read_text().splitlines()][-2:] == ["lesen", "updates"]
    with db.get() as conn:
        assert len(metrics.series(conn, sid, "os:load")) >= 1
    assert hosts.poll_all() == [sid]            # der Zeitgeber steht: die Abfrage läuft gleich hier


def test_platten_seltener_im_verlauf_und_aelteres_skript(admin, clean, monkeypatch):
    sid = server(admin)
    count = lambda name: len(metrics.series(db.connect(), sid, name))       # noqa: E731
    assert count("os:disk:tank") == 1 and count("os:load") == 1
    clock = {"now": 2_000_000_000.0}
    monkeypatch.setattr(hosts.time, "time", lambda: clock["now"])
    monkeypatch.setattr(metrics.time, "time", lambda: clock["now"])
    hosts._disk_slot.clear()
    for minute in range(11):                    # elf Lesungen im Minutentakt
        clock["now"] = 2_000_000_000.0 + 60 * minute + 30
        assert hosts.poll(sid) is True
    with db.get() as conn:
        rows = dict(conn.execute("SELECT metric, COUNT(*) FROM samples WHERE system_id=? AND at >= 2000000000 GROUP BY metric", (sid,)).fetchall())
    assert rows["os:load"] == 11 and rows["os:disk:tank"] == 3 and rows["os:disk:/"] == 3      # Platten nur alle fünf Minuten
    monkeypatch.undo()
    # auf dem Server liegt noch die erste Fassung des Programms: Es geht weiter, mit einem Hinweis und dem Befehl dazu
    assert not state(sid)["script_old"] and "ältere Fassung" not in admin.get("/systeme/{}".format(sid)).text
    monkeypatch.setenv("FAKE_SSH_OLD", "1")
    assert hosts.poll(sid, force=True) is True
    entry = state(sid)
    assert entry["script_old"] and entry["level"] == "ok" and [d["mount"] for d in entry["data"]["disks"]][0] == "/"
    assert "ältere Fassung des Programms «maschinist-lesen»" in admin.get("/systeme/{}".format(sid)).text
    html = admin.get(page(sid)).text
    assert "So holst du die neue" in html and html.count("curl -fsS http://testserver/static/maschinist-lesen.sh") == 3


def test_auffaelligkeiten(admin, clean, monkeypatch):
    sid = server(admin)
    monkeypatch.setenv("FAKE_SSH_FULL", "1")
    monkeypatch.setenv("FAKE_SSH_FAILED", "1")
    monkeypatch.setenv("FAKE_SSH_NOAPT", "1")
    assert hosts.poll(sid, force=True) is True
    entry = state(sid)
    assert entry["level"] == "critical" and entry["reasons"] == ["/srv 98 %", "muster-dienst.service"] and entry["n_updates"] == 0
    html = admin.get("/systeme/{}".format(sid)).text
    assert "Auffällig: /srv 98 %, muster-dienst.service" in html and "keinen Paketverwalter" in html and ">ja<" in html
    with db.get() as conn:
        assert hosts.counts(conn) == {"total": 1, "trouble": 1, "down": 0, "updates": 0, "reboot": 1}
    assert "Neustart nötig" in admin.get("/").text


# --------------------------------------------------------------------------- #
# Wenn es nicht geht
# --------------------------------------------------------------------------- #

def test_ursachen(admin, clean, calls, monkeypatch):
    sid = server(admin)
    for knob, cause, level, word in (("FAKE_SSH_DOWN", "silent", "down", "keine Verbindung über SSH"),
                                     ("FAKE_SSH_NOSCRIPT", "script", "down", "antwortet nicht das Programm «maschinist-lesen»"),
                                     ("FAKE_SSH_CUT", "script", "down", "antwortet nicht das Programm «maschinist-lesen»"),
                                     ("FAKE_SSH_NEWKEY", "hostkey", "denied", "anderen Schlüssel als den bestätigten"),
                                     ("FAKE_SSH_DENIED", "auth", "denied", "nimmt den Schlüssel von Maschinist nicht an")):
        monkeypatch.setenv(knob, "1")
        assert hosts.poll(sid, force=True) is False, knob
        entry = state(sid)
        assert (entry["cause"], entry["level"], entry["read"]) == (cause, level, True), knob      # die letzte Lesung bleibt stehen
        assert word in admin.get("/systeme/{}".format(sid)).text, knob
        monkeypatch.delenv(knob)
    # abgelehnt: Maschinist klopft von selbst erst nach einer Viertelstunde wieder an
    monkeypatch.setenv("FAKE_SSH_DENIED", "1")
    with db.get() as conn:      # der Zugang ist nicht eben erst geändert worden
        conn.execute("UPDATE accesses SET changed_at=datetime('now', '-1 minute') WHERE system_id=?", (sid,))
    calls.write_text("")
    assert hosts.poll(sid) is None and hosts.poll(sid) is None and calls.read_text() == ""
    assert "erst nach einer Viertelstunde" in admin.get("/systeme/{}".format(sid)).text
    r = step(admin, sid, "ssh_test")                                    # auf Knopfdruck sofort – mit dem Grund in Worten
    assert "Die Verbindung kam nicht zustande. Der Server nimmt den Schlüssel von Maschinist nicht an." in r.text and "Permission denied" in r.text
    monkeypatch.delenv("FAKE_SSH_DENIED")
    with db.get() as conn:
        conn.execute("UPDATE host_state SET checked_at=datetime('now', '-16 minutes') WHERE system_id=?", (sid,))
    assert hosts.poll(sid) is True and state(sid)["level"] == "ok"

    # der private Schlüssel lässt sich nicht lesen (etwa nach einer Wiederherstellung mit fremdem Tresor): kein Absturz
    with db.get() as conn:
        conn.execute("UPDATE settings SET value=? WHERE key='ssh.private'", (vault.encrypt("x", "anderer:zweck"),))
    assert hosts.poll(sid, force=True) is False and state(sid)["level"] == "down"
    assert admin.get(page(sid)).status_code == 200 and admin.get("/systeme/{}".format(sid)).status_code == 200


def test_server_neu_aufgesetzt_und_adresse_geaendert(admin, clean, monkeypatch):
    sid = server(admin)
    old = ssh.fingerprint(HOST_KEY)
    # derselbe Zugang neu gespeichert: Der bestätigte Schlüssel bleibt
    add_ssh(admin, sid)
    assert state(sid)["confirmed"] and old in admin.get(page(sid)).text
    # der Server zeigt einen neuen Schlüssel: neu abrufen und bestätigen
    monkeypatch.setenv("FAKE_SSH_NEWKEY", "1")
    assert hosts.poll(sid, force=True) is False and state(sid)["cause"] == "hostkey"
    r = step(admin, sid, "ssh_scan")
    new = ssh.fingerprint(NEW_KEY)
    assert new in r.text and old in r.text and new != old            # beide stehen da: der bestätigte und der neue
    assert state(sid)["cause"] == "hostkey"                          # abrufen allein ändert nichts
    assert "Die Verbindung steht" in step(admin, sid, "ssh_trust", fingerprint=new).text and state(sid)["level"] == "ok"
    # andere Adresse oder anderer Port: ein anderer Rechner – der Schlüssel muss neu bestätigt werden
    add_ssh(admin, sid, address="192.0.2.22")
    assert not state(sid)["confirmed"] and state(sid)["level"] == "unconfirmed"
    trust(admin, sid)
    add_ssh(admin, sid, address="192.0.2.22", port="2222")
    assert state(sid)["level"] == "unconfirmed"
    # unter der Adresse antwortet niemand
    add_ssh(admin, sid, address="192.0.2.99")
    assert "Der Schlüssel des Servers liess sich nicht abrufen" in step(admin, sid, "ssh_scan").text


def test_eingaben_und_rechte(admin, clean, make_user):
    sid = add_system(admin, "Server Recht", "192.0.2.21")
    for bad, word in (({"username": "Root"}, "Kleinbuchstaben"), ({"username": "-x"}, "Kleinbuchstaben"), ({"address": "-oProxyCommand=x"}, "Adresse"),
                      ({"port": "0"}, "1 bis 65535")):
        r = add_ssh(admin, sid, **bad)
        assert word in r.text and state(sid) is None, bad
    assert step(admin, sid, "ssh_scan").status_code == 404                          # ohne Zugang gibt es nichts abzurufen
    add_ssh(admin, sid)
    trust(admin, sid)
    reader, nobody = make_user("linuxleserin", {"systeme": 1}), make_user("ohnelinux", {"ipmi": 2})
    assert "Server Recht" in reader.get("/systeme").text and reader.get("/systeme/{}".format(sid)).status_code == 200
    assert reader.post("/systeme/{}".format(sid), data={"csrf": reader.csrf}).status_code in (200, 303)       # lesen darf sie auch sofort
    assert "/admin/systeme" not in reader.get("/systeme/{}".format(sid)).text
    assert nobody.get("/systeme").status_code == 403 and nobody.get("/systeme/{}".format(sid)).status_code == 403
    for client in (reader, nobody):                                                 # Zugänge verwalten nur Administratoren
        assert client.get(page(sid)).status_code == 403
        assert client.post(page(sid), data={"csrf": client.csrf, "action": "ssh_test"}).status_code == 403
    assert admin.post("/systeme/{}".format(sid), data={"csrf": "falsch"}).status_code == 400
    # der Zugang ist weg: Der Stand gilt nicht mehr, der Verlauf bleibt
    admin.post(page(sid), data={"csrf": admin.csrf, "action": "access_delete", "kind": "ssh"})
    assert state(sid) is None and admin.get("/systeme/{}".format(sid)).status_code == 404
    with db.get() as conn:
        assert conn.execute("SELECT COUNT(*) FROM host_state").fetchone()[0] == 0 and metrics.metrics(conn, sid)


# --------------------------------------------------------------------------- #
# Das Skript auf dem Server
# --------------------------------------------------------------------------- #

def run_script(*args, **env):
    return subprocess.run(["sh", str(SCRIPT)] + list(args), capture_output=True, text=True, timeout=60,
                          env=dict({"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}, **env))


def test_skript_nimmt_nur_seine_auftraege_an():
    assert subprocess.run(["sh", "-n", str(SCRIPT)]).returncode == 0
    for bad in ("rm -rf /", "lesen; id", "sh", "updates --alles", "LESEN", "einspielen", "einspielen rm", "einspielen voll alles", "stand", "stand 1x", "stand 1 2",
                "stand 1234567890123", "neustart jetzt", "_lauf 1 alles", "$(id)", "listen *"):
        out = run_script(SSH_ORIGINAL_COMMAND=bad)
        assert out.returncode == 64 and out.stdout == "" and "nicht erlaubt" in out.stderr, bad
    # was ssh verlangt, gilt – nicht, was auf der Befehlszeile steht
    out = run_script("lesen", SSH_ORIGINAL_COMMAND="id")
    assert out.returncode == 64
    out = run_script(SSH_ORIGINAL_COMMAND="updates")
    assert out.returncode == 0 and out.stdout.startswith("maschinist-lesen {} updates\n".format(hosts.SCRIPT_VERSION))
    assert out.stdout.endswith("[ende]\n") and hosts.SCRIPT_VERSION >= 8
    hosts.parse_updates(out.stdout)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="das Skript liest /proc: nur unter Linux")
def test_skript_auf_einem_echten_linux():
    out = run_script(SSH_ORIGINAL_COMMAND="lesen")
    assert out.returncode == 0, out.stderr
    data = hosts.parse(out.stdout)
    assert data["os"]["kernel"] and data["os"]["cpus"] >= 1 and data["os"]["uptime"] > 0 and data["os"]["name"]
    assert all(isinstance(v, float) for v in data["load"]) and 0 <= data["cpu"] <= 100
    assert data["mem"]["total"] > 0 and 0 <= data["mem"]["percent"] <= 100
    assert data["disks"] and all(d["mount"].startswith("/") and 0 <= d["percent"] <= 100 for d in data["disks"])
    assert hosts.level_of(data)[0] in ("ok", "warning", "critical") and hosts.values_of(data)["os:load"] is not None
