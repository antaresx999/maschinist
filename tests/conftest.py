import os
import re
import tempfile

import pytest

# Vor dem Import des Programms: eigene Testdatenbank und ein bekanntes Administrator-Passwort
_tmp = tempfile.mkdtemp(prefix="maschinist-test-")
os.environ.update({
    "MASCHINIST_DATA": _tmp,
    "MASCHINIST_ADMIN_USER": "admin",
    "MASCHINIST_ADMIN_PASSWORD": "admin-test-passwort",
    # ein nachgestelltes ipmitool: Kein Test spricht mit einem echten Gerät
    "MASCHINIST_IPMITOOL_BIN": os.path.join(os.path.dirname(__file__), "fake_ipmitool.py"),
    # ebenso ein nachgestelltes ssh: Kein Test meldet sich an einem echten Server an
    "MASCHINIST_SSH_BIN": os.path.join(os.path.dirname(__file__), "fake_ssh.py"),
    "MASCHINIST_SSH_KEYSCAN_BIN": os.path.join(os.path.dirname(__file__), "fake_ssh_keyscan.py"),
    # und ein nachgestelltes snmpbulkwalk: Kein Test fragt ein echtes Gerät
    "MASCHINIST_SNMPWALK_BIN": os.path.join(os.path.dirname(__file__), "fake_snmp.py"),
})

from fastapi.testclient import TestClient  # noqa: E402

from app import db, security, tasks  # noqa: E402
from app.main import app  # noqa: E402

ADMIN = ("admin", "admin-test-passwort")
GERMAN = {"accept-language": "de-CH,de;q=0.9"}


def csrf_of(client, url="/login"):
    html = client.get(url).text
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def login(client, username, password):
    """Meldet an und merkt sich das Formular-Token der Sitzung in ``client.csrf``."""
    tok = csrf_of(client)
    r = client.post("/login", data={"username": username, "password": password, "csrf": tok, "next": "/"},
                    follow_redirects=False)
    if r.status_code == 303:
        client.csrf = csrf_of(client, "/konto")
    return r


@pytest.fixture(scope="session", autouse=True)
def _started():
    """Startet das Programm einmal (legt das Administrator-Konto an)."""
    with TestClient(app):
        yield


@pytest.fixture(autouse=True)
def _no_throttle():
    # Der Zeitgeber darf in den Tests nicht mitlaufen: Er begänne mitten in einem Test von selbst zu sichern oder
    # Aufträge auszuführen. Was er täte (run_due, run_job, backup.tick), rufen die Tests selbst auf.
    tasks.stop()
    security.login_limiter.hits.clear()
    security.code_limiter.hits.clear()


@pytest.fixture
def anon():
    return TestClient(app, headers=GERMAN)


@pytest.fixture
def admin():
    c = TestClient(app, headers=GERMAN)
    assert login(c, *ADMIN).status_code == 303
    return c


@pytest.fixture
def make_user(admin):
    """Legt über die Benutzerverwaltung ein Konto an und gibt einen angemeldeten Client zurück."""
    made = []

    def make(name, rights=None, role="user", password="benutzer-passwort", lang=""):
        data = {"csrf": admin.csrf, "username": name, "display_name": name.title(), "password": password,
                "role": role, "lang": lang}
        data.update({"right_" + k: str(v) for k, v in (rights or {}).items()})
        r = admin.post("/admin/benutzer/neu", data=data, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/admin/benutzer", r.text
        c = TestClient(app, headers=GERMAN)
        assert login(c, name, password).status_code == 303
        made.append(name)
        return c

    return make


def user_id(admin, name):
    html = admin.get("/admin/benutzer").text
    return int(re.search(r"<b>{}</b>.*?/admin/benutzer/(\d+)".format(re.escape(name)), html, re.S).group(1))


@pytest.fixture
def clean():
    """Leerer Bestand: keine Systeme, Gruppen und Aufträge. Das Protokoll bleibt – es lässt sich nicht löschen."""
    def wipe():
        with db.get() as conn:
            for table in ("app_updates", "app_releases", "app_actions", "app_file_versions", "app_files", "app_templates", "app_state", "apps", "auto_actions", "snmp_state", "update_plans", "notify_outbox", "notify_channels", "incidents", "watch_state", "watch_rules", "reach_state", "settings", "host_state",
                          "samples", "bmc_events", "bmc_state", "accesses", "systems", "system_groups", "jobs"):
                conn.execute("DELETE FROM {}".format(table))
    wipe()
    yield
    wipe()
