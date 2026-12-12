"""Etappe E1: Sicherung und Wiederherstellung mit Borg – gegen ein nachgestelltes Borg und, wo vorhanden, das echte."""
import json
import shutil
import sqlite3
import stat
import subprocess
from datetime import datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import backup, config, db, systems, tasks, vault
from app.main import app

from .conftest import ADMIN, GERMAN, login
from .test_systeme import SECRET, add_bmc, add_system

FAKE = str(Path(__file__).parent / "fake_borg.py")
URL = "/admin/sicherung"


@pytest.fixture
def borg(clean, tmp_path, monkeypatch):
    """Frischer Ordner «sicherung», leerer Verlauf, nachgestelltes Borg, Repository in einem Wegwerf-Ordner."""
    def wipe():
        shutil.rmtree(config.BACKUP_DIR, ignore_errors=True)
        with db.get() as conn:
            conn.execute("DELETE FROM backup_runs")
    wipe()
    env_file = tmp_path / "maschinist.env"
    env_file.write_text("MASCHINIST_PORT=8080\n")
    monkeypatch.setattr(config, "BORG_BIN", FAKE)
    monkeypatch.setattr(config, "ENV_FILE", env_file)
    yield tmp_path / "repo"
    wipe()


def post(c, action, **data):
    return c.post(URL, data=dict(data, csrf=c.csrf, action=action))


def setup(admin, repo, **more):
    r = post(admin, "save", repo=str(repo), enabled="1", hour="3", keep_daily="14", keep_weekly="8", keep_monthly="24", **more)
    assert "Einstellungen der Sicherung sind gespeichert" in r.text
    assert "Das Repository ist angelegt" in post(admin, "init").text


def archive_dir(repo):
    return sorted((repo / "archives").iterdir())[-1]


def names():
    with db.get() as conn:
        return {r[0] for r in conn.execute("SELECT name FROM systems")}


def secret(system_id):
    with db.get() as conn:
        return systems.secret_of(conn, system_id, "bmc")


def audit_last(action):
    with db.get() as conn:
        return dict(conn.execute("SELECT * FROM audit WHERE action=? ORDER BY id DESC LIMIT 1", (action,)).fetchone())


def test_einrichten_und_sichern(admin, borg):
    html = admin.get(URL).text
    assert "noch nicht eingerichtet" in html and "borg 1.4.0 (nachgestellt)" in html and "Jetzt sichern" not in html
    assert 'command="borg serve --restrict-to-repository' in html and "ssh-ed25519 AAAA" in html
    assert "Die Adresse des Repositorys ist ungültig" in post(admin, "save", repo="http://falsch").text
    assert "Repository /" in post(admin, "check").text or "kein Repository" in post(admin, "check").text     # noch nichts eingetragen

    setup(admin, borg)
    st = backup.settings()
    assert len(st["passphrase"]) >= 40 and st["enabled"] and st["repo"] == str(borg)       # Passphrase selbst erzeugt
    assert st["encryption"] == "repokey-blake2"
    mode = stat.S_IMODE((config.BACKUP_DIR / "einstellungen.json").stat().st_mode)
    assert mode == 0o600 and stat.S_IMODE((config.BACKUP_DIR / "ssh" / "id_ed25519").stat().st_mode) == 0o600
    assert "Die Verbindung steht" in post(admin, "check").text
    assert "A repository already exists" in post(admin, "init").text                        # Borg nennt den Grund
    html = admin.get(URL).text
    assert "Seit über zwei Tagen ist keine Sicherung gelungen" in html and "Jetzt sichern" in html     # noch nie gesichert
    assert "liegt auf diesem Rechner" in html
    assert audit_last("backup_settings")["detail"] == str(borg) and audit_last("backup_init")["username"] == "admin"

    sid = add_system(admin, "Gesicherter Server", "server.beispiel.lan")
    add_bmc(admin, sid)
    ok, name = backup.backup_now("manual")
    assert ok and name.startswith("maschinist-20")
    stored = archive_dir(borg)
    assert stored.name == name
    assert sorted(str(p.relative_to(stored)) for p in stored.rglob("*") if p.is_file()) == [
        "sicherung/stand/info.json", "sicherung/stand/maschinist.db", "sicherung/stand/maschinist.env", "sicherung/stand/vault.key"]
    info = json.loads((stored / "sicherung/stand/info.json").read_text())
    assert info["schema"] == len(db.MIGRATIONS) and info["release"]
    copy = sqlite3.connect(stored / "sicherung/stand/maschinist.db")
    assert copy.execute("SELECT name FROM systems").fetchall() == [("Gesicherter Server",)]
    assert copy.execute("SELECT COUNT(*) FROM users WHERE username='admin'").fetchone()[0] == 1       # Benutzer sind dabei
    assert copy.execute("SELECT secret FROM accesses").fetchone()[0].startswith("v1:")
    copy.close()
    assert (stored / "sicherung/stand/vault.key").read_text() == config.VAULT_KEY.read_text()
    # Passphrase und SSH-Schlüssel gehen nie ins Archiv, das Passwort des Zugangs nur verschlüsselt; der Zwischenstand ist weg
    for path in stored.rglob("*"):
        if path.is_file():
            assert st["passphrase"].encode() not in path.read_bytes() and SECRET.encode() not in path.read_bytes()
    assert not (config.DATA_DIR / backup.STAGE).exists()

    html = admin.get(URL + "?archive=1").text
    assert name in html and "gelungen" in html and "Sicherung, von Hand" in html and "Wiederherstellen" in html
    assert "Seit über zwei Tagen" not in html and "täglich ab 3 Uhr" in html
    row = audit_last("backup_run")
    assert (row["detail"], row["ok"], row["username"]) == (name, 1, "")             # ohne Benutzer: Maschinist selbst


def test_jetzt_sichern_laeuft_als_auftrag(admin, borg):
    setup(admin, borg)
    assert "Die Sicherung läuft" in post(admin, "run").text
    assert "Es läuft schon eine Sicherung" in post(admin, "run").text                 # kein zweiter Auftrag daneben
    with db.get() as conn:
        waiting = [dict(r) for r in conn.execute("SELECT * FROM jobs WHERE kind='backup'")]
    assert len(waiting) == 1 and waiting[0]["state"] == "queued" and waiting[0]["username"] == "admin"
    assert tasks.run_job(waiting[0]["id"]) == "done"
    with db.get() as conn:
        job = tasks.job(conn, waiting[0]["id"])
    assert job["result"] == archive_dir(borg).name
    assert "Sicherung" in admin.get("/admin/auftraege").text and "fertig" in admin.get("/admin/auftraege").text
    row = audit_last("backup_run")
    assert (row["username"], row["ok"], row["detail"]) == ("admin", 1, job["result"])
    # ein Auftrag, der scheitert, sagt warum
    backup.save_settings({"repo": str(borg) + "-weg"})
    post(admin, "run")
    with db.get() as conn:
        second = conn.execute("SELECT id FROM jobs WHERE kind='backup' AND state='queued'").fetchone()[0]
    assert tasks.run_job(second) == "failed"
    with db.get() as conn:
        assert "does not exist" in tasks.job(conn, second)["result"]
    assert audit_last("backup_run")["ok"] == 0
    assert "sicherung" in [t["name"] for t in tasks.PERIODIC]                         # der tägliche Lauf hängt am Zeitgeber


def test_wiederherstellen(admin, borg, make_user):
    setup(admin, borg)
    kept = add_system(admin, "Bleibt erhalten", "bleibt.beispiel.lan")
    add_bmc(admin, kept)
    make_user("vorher", {"ipmi": 1})
    ok, name = backup.backup_now()
    assert ok
    old_key = config.VAULT_KEY.read_text()

    # danach geht einiges verloren und kommt Neues dazu – auch der Schlüssel des Tresors ist ein anderer
    admin.post("/admin/systeme/{}".format(kept), data={"csrf": admin.csrf, "action": "delete"})
    config.VAULT_KEY.unlink()
    vault.reload()
    later = add_system(admin, "Später angelegt")
    add_bmc(admin, later, secret="anderes Passwort")
    make_user("nachher", {"ipmi": 2})
    assert config.VAULT_KEY.read_text() != old_key and names() == {"Später angelegt"}

    form = admin.get(URL + "/wiederherstellen?archiv=" + name).text
    assert name in form and "Alles, was seit dieser Sicherung dazugekommen ist, geht verloren" in form
    data = {"csrf": admin.csrf, "archive": name}
    r = admin.post(URL + "/wiederherstellen", data=dict(data, password="falsch"))
    assert r.status_code == 400 and "bisherige Passwort stimmt nicht" in r.text and names() == {"Später angelegt"}
    r = admin.post(URL + "/wiederherstellen", data=dict(data, archive="--help", password=ADMIN[1]))
    assert r.status_code == 400 and "Name des Archivs ist ungültig" in r.text
    r = admin.post(URL + "/wiederherstellen", data=dict(data, archive="gibtesnicht", password=ADMIN[1]))
    assert r.status_code == 400 and "does not exist" in r.text and names() == {"Später angelegt"}

    r = admin.post(URL + "/wiederherstellen", data=dict(data, password=ADMIN[1]), follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert "Wiederhergestellt aus «{}»".format(name) in admin.get("/login").text
    assert admin.get("/", follow_redirects=False).status_code == 303           # abgemeldet

    # der Stand von damals ist zurück: System, Zugang samt lesbarem Passwort, Benutzer – und das Spätere ist weg
    assert names() == {"Bleibt erhalten"}
    assert config.VAULT_KEY.read_text() == old_key and stat.S_IMODE(config.VAULT_KEY.stat().st_mode) == 0o600
    assert secret(kept) == SECRET
    with db.get() as conn:
        users = {r[0] for r in conn.execute("SELECT username FROM users")}
        assert "vorher" in users and "nachher" not in users
        last = dict(conn.execute("SELECT * FROM backup_runs ORDER BY id DESC LIMIT 1").fetchone())
        assert (last["kind"], last["ok"], last["archive"]) == ("restore", 1, name)
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    row = audit_last("backup_restore")
    assert (row["username"], row["detail"]) == ("admin", name)
    # der Stand von vor der Wiederherstellung liegt als Kopie bereit – Datenbank und der Schlüssel dazu
    before = sqlite3.connect(config.BACKUP_DIR / "vor-wiederherstellung.db")
    assert before.execute("SELECT name FROM systems").fetchall() == [("Später angelegt",)]
    before.close()
    assert (config.BACKUP_DIR / "vault.key.vor-wiederherstellung").read_text() != old_key
    assert (config.BACKUP_DIR / "maschinist.env.aus-sicherung").read_text() == "MASCHINIST_PORT=8080\n"
    assert not list(config.BACKUP_DIR.glob("zurueck-*"))
    # anmelden wie damals, und die Sicherung läuft weiter (ihre Einstellungen lagen nie in der Datenbank)
    fresh = TestClient(app, headers=GERMAN)
    assert login(fresh, *ADMIN).status_code == 303
    assert "Wiederherstellung" in fresh.get(URL).text and backup.backup_now()[0]


def downgrade(path, step, tmp_path, monkeypatch):
    """Bringt eine Datenbank auf den Stand nach Schritt ``step``: Was spätere Schritte anlegen, verschwindet.

    Verglichen wird mit zwei frisch angelegten Datenbanken – so kennt der Test auch künftige Schritte von selbst.
    """
    def fresh(migrations):
        target = tmp_path / "schema-{}.db".format(len(migrations))
        with monkeypatch.context() as patch:
            patch.setattr(config, "DB_PATH", target)
            patch.setattr(db, "MIGRATIONS", migrations)
            db.init()
        return sqlite3.connect(target)

    def found(conn, kind):
        return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type=? AND name NOT LIKE 'sqlite_%'", (kind,))}

    def columns(conn, table):
        return {r[1] for r in conn.execute("PRAGMA table_info({})".format(table))}

    old, new, conn = fresh(db.MIGRATIONS[:step]), fresh(db.MIGRATIONS), sqlite3.connect(path)
    for index in found(new, "index") - found(old, "index"):
        conn.execute("DROP INDEX IF EXISTS {}".format(index))
    for table in found(new, "table") - found(old, "table"):
        conn.execute("DROP TABLE IF EXISTS {}".format(table))
    for table in found(old, "table"):
        for column in columns(new, table) - columns(old, table):
            conn.execute("ALTER TABLE {} DROP COLUMN {}".format(table, column))
    conn.execute("PRAGMA user_version = {}".format(step))
    conn.commit()
    for c in (old, new, conn):
        c.close()


def test_archive_die_nicht_passen(admin, borg, tmp_path, monkeypatch):
    setup(admin, borg)
    add_system(admin, "Heute")
    assert backup.backup_now()[0]
    stored = archive_dir(borg) / "sicherung/stand/maschinist.db"

    def edit(sql):
        conn = sqlite3.connect(stored)
        conn.executescript(sql)
        conn.close()

    # aus einer neueren Fassung: abgewiesen, nichts geändert
    edit("PRAGMA user_version = 99;")
    with pytest.raises(backup.Invalid) as info:
        backup.restore(archive_dir(borg).name)
    assert info.value.key == "bak.err_newer" and names() == {"Heute"}
    assert not (config.BACKUP_DIR / "vor-wiederherstellung.db").exists() and not backup.running["kind"]

    # aus einer älteren Fassung (Stand von Schritt 1, vor den Systemen): wird beim Wiederherstellen auf den heutigen
    # Stand der Tabellen gehoben
    downgrade(stored, 1, tmp_path, monkeypatch)
    edit("UPDATE users SET display_name = 'Aus alter Sicherung' WHERE username = 'admin';")
    backup.restore(archive_dir(borg).name)
    assert names() == set()
    with db.get() as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == len(db.MIGRATIONS)
        assert conn.execute("SELECT display_name FROM users WHERE username='admin'").fetchone()[0] == "Aus alter Sicherung"
        assert [r[0] for r in conn.execute("SELECT kind FROM backup_runs")] == ["restore"]
        assert [r[0] for r in conn.execute("SELECT action FROM audit")] == ["backup_restore"]     # das Protokoll beginnt neu
        conn.execute("UPDATE users SET display_name = 'Administrator' WHERE username = 'admin'")

    # beschädigt: abgewiesen
    stored.write_bytes(b"das ist keine Datenbank" * 100)
    with pytest.raises(backup.Invalid) as info:
        backup.restore(archive_dir(borg).name)
    assert info.value.key == "bak.err_damaged"
    stored.unlink()
    with pytest.raises(backup.Invalid) as info:
        backup.restore(archive_dir(borg).name)
    assert info.value.key == "bak.err_no_db"


def test_schluessel_laesst_sich_nicht_ersetzen(admin, borg, tmp_path, monkeypatch):
    """Scheitert der Tausch des Schlüssels, bleibt die Datenbank, wie sie ist."""
    setup(admin, borg)
    sid = add_system(admin, "Vor dem Versuch")
    add_bmc(admin, sid)
    assert backup.backup_now()[0]
    add_system(admin, "Seither")
    key = config.VAULT_KEY.read_text()
    monkeypatch.setattr(config, "VAULT_KEY", tmp_path / "gibt" / "es" / "nicht" / "vault.key")      # Ordner fehlt
    with pytest.raises(backup.Invalid) as info:
        backup.restore(archive_dir(borg).name)
    monkeypatch.undo()
    vault.reload()
    assert info.value.key == "bak.err_vault_key" and names() == {"Vor dem Versuch", "Seither"}
    assert config.VAULT_KEY.read_text() == key and secret(sid) == SECRET and not backup.running["kind"]


def test_misslungene_laeufe(admin, borg, monkeypatch):
    setup(admin, borg)

    def last():
        with db.get() as conn:
            return dict(conn.execute("SELECT * FROM backup_runs ORDER BY id DESC LIMIT 1").fetchone())

    monkeypatch.setenv("FAKE_BORG_FAIL", "create")
    ok, message = backup.backup_now("auto")
    assert not ok and message == "Borg meldet Fehler 2. Connection closed by remote host. Is borg working on the server?"
    assert (last()["ok"], last()["kind"], last()["message"]) == (0, "auto", message) and not backup.running["kind"]
    assert "misslungen" in admin.get(URL).text and "Is borg working on the server?" in admin.get(URL).text
    assert (audit_last("backup_run")["ok"], audit_last("backup_run")["detail"]) == (0, message)

    monkeypatch.setenv("FAKE_BORG_FAIL", "")
    monkeypatch.setenv("FAKE_BORG_KILL", "create")           # von aussen beendet: gilt nicht als gelungen
    ok, message = backup.backup_now()
    assert not ok and "Borg wurde von aussen beendet (Signal 9)" in message and last()["ok"] == 0
    assert "Seit über zwei Tagen ist keine Sicherung gelungen" in admin.get("/").text

    monkeypatch.setenv("FAKE_BORG_KILL", "")
    monkeypatch.setenv("FAKE_BORG_FAIL", "prune")            # gesichert ist gesichert, auch wenn das Ausdünnen scheitert
    ok, _ = backup.backup_now()
    assert ok and last()["ok"] == 1 and "liessen sich nicht ausdünnen" in last()["message"]

    monkeypatch.setenv("FAKE_BORG_FAIL", "")
    backup.save_settings({"passphrase": "falsch"})
    assert "passphrase supplied in BORG_PASSPHRASE is incorrect" in post(admin, "check").text
    backup.save_settings({"repo": str(borg) + "-woanders"})
    assert "does not exist" in post(admin, "check").text
    backup.save_settings({"repo": "ssh://borg@unbestaetigt.example/./repo"})
    assert "Host key verification failed" in post(admin, "check").text
    monkeypatch.setattr(config, "BORG_BIN", "/gibt/es/nicht/borg")
    assert not backup.backup_now()[0] and "nicht installiert" in admin.get(URL).text


def test_unverschluesseltes_repository(admin, borg, monkeypatch):
    """Das Archiv enthält die Zugangsdaten zu allen Systemen samt Schlüssel – ein unverschlüsseltes wird gemeldet."""
    setup(admin, borg)
    assert backup.backup_now()[0] and "nicht verschlüsselt" not in admin.get("/").text
    monkeypatch.setenv("FAKE_BORG_MODE", "none")
    r = post(admin, "check")
    assert "ist nicht verschlüsselt" in r.text and "Die Verbindung steht" not in r.text
    assert backup.settings()["encryption"] == "none"
    assert "ist nicht verschlüsselt" in admin.get("/").text and "ist nicht verschlüsselt" in admin.get(URL).text
    # eine andere Adresse: über deren Verschlüsselung ist noch nichts bekannt
    post(admin, "save", repo=str(borg) + "-neu", enabled="1")
    assert backup.settings()["encryption"] == "" and "ist nicht verschlüsselt" not in admin.get(URL).text
    monkeypatch.setenv("FAKE_BORG_MODE", "repokey-blake2")
    post(admin, "save", repo=str(borg), enabled="1")
    assert "Die Verbindung steht" in post(admin, "check").text and backup.settings()["encryption"] == "repokey-blake2"


def test_zeitplan(admin, borg):
    assert not backup.due(datetime(2026, 12, 8, 4, 0))                 # nicht eingerichtet
    setup(admin, borg)
    today = datetime.now().replace(hour=4, minute=0)
    assert not backup.due(today.replace(hour=2))                       # vor der eingestellten Stunde
    assert backup.due(today) and backup.due(today.replace(hour=23))
    assert backup.backup_now("manual")[0] and backup.due(today)        # eine von Hand ersetzt die tägliche nicht
    assert backup.backup_now("auto")[0] and not backup.due(today)      # heute schon gelaufen
    backup.save_settings({"enabled": False})
    with db.get() as conn:
        conn.execute("DELETE FROM backup_runs")
    assert not backup.due(today)
    # ein misslungener Versuch zählt als Versuch: nicht jede Minute neu
    backup.save_settings({"enabled": True, "repo": str(borg) + "-weg"})
    assert not backup.backup_now("auto")[0] and not backup.due(today)


def test_nur_aufbewahren_was_eingestellt_ist(admin, borg):
    setup(admin, borg)
    post(admin, "save", repo=str(borg), keep_daily="2", keep_weekly="0", keep_monthly="0", hour="99")
    assert backup.settings()["hour"] == 23 and backup.settings()["passphrase"]         # Passphrase bleibt, Unsinn wird begrenzt
    assert backup.settings()["encryption"] == "repokey-blake2"                           # dieselbe Adresse: bleibt bekannt
    for stamp in ("2026-12-01T030000", "2026-12-02T030000", "2026-12-03T030000"):
        (borg / "archives" / ("maschinist-" + stamp)).mkdir()
    assert backup.backup_now()[0]
    assert len(list((borg / "archives").iterdir())) == 2
    assert len(backup.archives()) == 2 and backup.archives()[0]["name"] > backup.archives()[1]["name"]     # neueste zuerst


def test_uebersicht_und_rechte(admin, borg, make_user):
    html = admin.get("/").text
    assert "Die Sicherung ist noch nicht eingerichtet" in html and 'href="/admin/sicherung"' in html
    setup(admin, borg)
    assert backup.backup_now()[0]
    html = admin.get("/").text
    assert "nicht eingerichtet" not in html and "keine Sicherung gelungen" not in html
    user = make_user("ohneadmin", {"ipmi": 2, "systeme": 2})
    assert "Sicherung" not in user.get("/").text
    assert user.get(URL).status_code == 403 and user.get(URL + "/wiederherstellen").status_code == 403
    for action in ("save", "run", "init", "check", "secret", "scan", "trust"):
        assert post(user, action).status_code == 403
    assert user.post(URL + "/wiederherstellen", data={"csrf": user.csrf, "archive": "x", "password": "x"}).status_code == 403
    assert admin.post(URL, data={"action": "run"}).status_code == 400                   # ohne Token
    assert post(admin, "quatsch").status_code == 400


def test_angaben_fuer_den_notfall(admin, borg):
    setup(admin, borg)
    passphrase = backup.settings()["passphrase"]
    assert passphrase not in admin.get(URL).text
    assert "bisherige Passwort stimmt nicht" in post(admin, "secret", password="falsch").text
    r = post(admin, "secret", password=ADMIN[1])
    assert passphrase in r.text and "BORG_KEY nachgestellt" in r.text and r.headers["cache-control"] == "no-store"
    assert passphrase not in admin.get(URL).text                                         # nur in dieser einen Antwort
    row = audit_last("backup_secret")
    assert row["username"] == "admin" and passphrase not in row["detail"]               # wer sie angesehen hat, steht im Protokoll


def test_ssh_schluessel_und_fingerabdruck(borg):
    public = backup.public_key()
    assert public.startswith("ssh-ed25519 ") and backup.public_key() == public          # entsteht einmal
    shown = subprocess.run(["ssh-keygen", "-lf", str(config.BACKUP_DIR / "ssh" / "id_ed25519.pub")],
                           capture_output=True, text=True).stdout.split()[1]
    scan = backup.parse_scan("# rechner:22 SSH-2.0-OpenSSH\nrechner {}\nrechner unsinn\n\n".format(" ".join(public.split()[:2])))
    assert [k["fingerprint"] for k in scan] == [shown] and scan[0]["type"] == "ssh-ed25519"
    assert backup.trust([k["line"] for k in scan] + ["boese -oProxyCommand=x"]) == 1
    assert backup.trusted() == scan
    assert backup.scan_host("/ein/ordner") == []
    env = backup._env(backup.settings())
    assert "StrictHostKeyChecking=yes" in env["BORG_RSH"] and "-F /dev/null" in env["BORG_RSH"]
    assert env["BORG_BASE_DIR"] == str(config.BACKUP_DIR / "borg")


@pytest.mark.skipif(not shutil.which("borg"), reason="Das echte Borg ist auf diesem Rechner nicht installiert")
def test_mit_echtem_borg(admin, borg, monkeypatch):
    monkeypatch.setattr(config, "BORG_BIN", "")
    setup(admin, borg)
    assert "repokey" in json.dumps(backup.check()) and backup.settings()["encryption"].startswith("repokey")
    sid = add_system(admin, "Echt gesichert", "echt.beispiel.lan")
    add_bmc(admin, sid)
    ok, name = backup.backup_now()
    assert ok, name
    assert [a["name"] for a in backup.archives()] == [name] and "BORG_KEY" in backup.key_export()
    admin.post("/admin/systeme/{}".format(sid), data={"csrf": admin.csrf, "action": "delete"})
    config.VAULT_KEY.unlink()
    vault.reload()
    backup.restore(name)
    assert names() == {"Echt gesichert"} and secret(sid) == SECRET
    assert backup.backup_now()[0] and len(backup.archives()) == 2
    backup.save_settings({"passphrase": "falsch"})
    with pytest.raises(backup.BorgError):
        backup.check()
