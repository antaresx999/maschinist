"""Vier Sprachen: Vollständigkeit der Dateien und Wahl der Sprache."""
import re
from pathlib import Path

from fastapi.testclient import TestClient

from app import appfiles, apps, audit, board, hosts, i18n, ipmi, metrics, modules, nas, notify, plans, snmp, ssh, systems, tasks, updates, watch
from app.main import app

from .conftest import csrf_of, login

APP = Path(__file__).parent.parent / "app"
WORDS = {"de": "Anmelden", "it": "Accedi", "fr": "Se connecter", "en": "Sign in"}


def test_alle_sprachen_haben_dieselben_texte():
    keys = set(i18n.TEXTS["de"])
    for lang in i18n.LANGS:
        assert set(i18n.TEXTS[lang]) == keys, lang
        for key, text in i18n.TEXTS[lang].items():
            german = i18n.TEXTS["de"][key]
            assert type(text) is type(german) and text, (lang, key)
            if isinstance(text, list):
                assert len(text) == len(german), (lang, key)
            else:   # dieselben Platzhalter wie im Deutschen
                assert set(re.findall(r"{(\w+)}", text)) == set(re.findall(r"{(\w+)}", german)), (lang, key)


def test_jeder_verwendete_text_ist_vorhanden():
    used = set()
    for path in list((APP / "templates").glob("*.html")) + list(APP.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        used |= set(re.findall(r"""\bt\(\s*['"]([a-z0-9_.]+)['"]""", source))          # t('schluessel')
        used |= set(re.findall(r"""['"]((?:error|users|account|login|dash|level|module|nav|sys|audit|job|bak|ipmi|watch|ntf|con|kvm|host|upd|plan|nas|heal|app|tpl)\.[a-z0-9_]+)['"]""", source))
    for m in modules.MODULES:      # was geplant ist, zeigen nur Module, die noch nicht gebaut sind
        used |= {"mod.{}.{}".format(m["key"], part) for part in ("name", "desc") + (() if m.get("built") else ("plan",))}
    used |= {"audit.a_" + a for a in audit.ACTIONS} | {"job.kind_" + k for k in tasks.HANDLERS}
    used |= {"job.state_" + s for s in ("queued", "running", "done", "failed", "interrupted")}
    used |= {"bak.kind_" + k for k in ("auto", "manual", "restore")}
    for kind, spec in systems.KINDS.items():          # ein Zugang ohne Passwort (SSH) hat dazu keinen Fehlertext
        used |= {"sys.kind_" + kind, "sys.err_user_" + kind} | ({"sys.err_secret_" + kind} if spec["secret"] else set())
        used |= {"sys.err_" + key for key in spec.get("text", {})}
    used |= {"host.level_" + k for k in ("ok", "warning", "critical", "down", "denied", "pending", "unconfirmed")}
    used |= {"host.cause_" + k for k, _ in ssh.CAUSES} | {"host.cause_script", "host.cause_unconfirmed"}
    used |= {"host.metric_" + k for k in ("load", "cpu", "mem", "swap", "disk")}
    used |= {"upd.mode_" + m for m in updates.MODES} | {"upd.act_" + a for a in ("alles", "sicherheit", "voll", "aufraeumen", "neustart")}
    used |= {"upd.act_text_" + a for a in ("alles", "sicherheit", "voll", "aufraeumen", "neustart")}
    used |= {"nas.cause_" + c for c, _ in snmp.CAUSES} | {"nas.metric_" + m for m in ("temp", "load", "cpu", "mem", "vol", "disk")}
    used |= {"nas.disk_{}".format(n) for n in range(1, 6)} | {"nas.health_{}".format(n) for n in range(1, 5)}
    used |= {"nas.raid_{}".format(n) for n in nas.RAID_NAMED} | {"nas.reason_" + r for r in ("system", "power", "fan", "cpu_fan", "pool", "disk", "volume")} | {"nas.kind_pool", "nas.kind_volume"}
    used |= {"app.level_" + k for k in ("ok", "warning", "critical", "pending", "unknown")} | {"app.metric_ms", "app.metric_mem"}
    used |= {"app.act_" + a for a in apps.ACTIONS} | {"app.act_text_" + a for a in apps.ACTIONS} | {"app.done_" + a for a in apps.ACTIONS}
    used |= {"app.cause_" + c for c in ("unlisted", "unlisted_file", "unlisted_action", "locked", "noaccess", "changed")}
    used |= {"app.file_origin_" + o for o in appfiles.ORIGINS}
    used |= {"dash.src_" + k for k in board.SOURCES} | {"dash.step_" + s for s in board.STEPS}
    used |= {"plan.mode_" + m for m in plans.MODES} | {"plan.notify_" + n for n in plans.NOTIFY} | {"plan.day_{}".format(d) for d in range(7)}
    used |= {"host.sum_" + k for k in ("systems", "trouble", "down", "updates", "reboot")} | {"mod.systeme.name"} if hosts else set()
    used |= {"sys.protocol_ipmi", "sys.protocol_redfish"} | {"sys.privilege_" + p.lower() for p in ipmi.PRIVILEGES} | {"ipmi.range_" + r for r in metrics.RANGES}
    used |= {"ipmi.level_" + k for k in ("ok", "warning", "critical", "down", "denied", "pending")} | {"ipmi.power_on", "ipmi.power_off"}
    used |= {"ipmi.status_" + k for k in ("ok", "nc", "cr", "nr", "na")} | {"ipmi.cause_silent", "ipmi.cause_cert"} | {"ipmi.cause_" + k for k, _ in ipmi.CAUSES}
    used |= {"ipmi.kind_" + k for k in ("temperature", "fan", "voltage", "current", "power", "other")}
    used |= {"ipmi.fan_" + m for m in ipmi.FAN_MODES} | {"ipmi.policy_" + p.replace("-", "_") for p in ipmi.POLICIES}
    used |= {"ipmi.net_" + k for k in ("address", "mask", "gateway", "source", "mac", "vlan", "hostname")}
    used |= {"ipmi.act_" + a for a in ipmi.POWER} | {"ipmi.act_text_" + a for a in ipmi.POWER} | {"ipmi.boot_" + d for d in ipmi.BOOT}
    used |= {"watch.kind_" + k for k in watch.KINDS} | {"watch.hint_" + k for k in watch.KINDS} | {"watch.severity_" + s for s in watch.SEVERITIES}
    used |= {"ntf.event_" + e for e in notify.EVENTS} | {"ntf.kind_" + k for k in notify.KINDS} | {"ntf.security_" + s for s in notify.SECURITY}
    used = {k for k in used if not k.endswith((".html", ".", "_"))}   # Namen von Vorlagen und zusammengesetzte Schlüssel
    assert len(used) > 60
    missing = sorted(k for k in used if k not in i18n.TEXTS["de"])
    assert not missing, missing
    # error.<Statuscode> setzt die Fehlerseite aus dem Code zusammen
    unused = sorted(k for k in i18n.TEXTS["de"] if k not in used and not re.fullmatch(r"error\.\d+", k))
    assert not unused, unused


def test_sprache_des_browsers():
    for lang, word in WORDS.items():
        c = TestClient(app, headers={"accept-language": "{0}-CH,{0};q=0.9,es;q=0.5".format(lang)})
        html = c.get("/login").text
        assert word in html and '<html lang="{}">'.format(lang) in html
    # Unbekannte Sprache: die Vorgabe (Deutsch)
    assert WORDS["de"] in TestClient(app, headers={"accept-language": "es"}).get("/login").text
    assert i18n.from_header("fr;q=0.5, it;q=0.8, en;q=abc") == "it"


def test_sprache_waehlen_vor_der_anmeldung():
    c = TestClient(app, headers={"accept-language": "de"})
    r = c.post("/sprache", data={"csrf": csrf_of(c), "lang": "fr", "next": "/login"})
    assert WORDS["fr"] in r.text
    assert WORDS["fr"] in c.get("/login").text
    c.post("/sprache", data={"csrf": csrf_of(c), "lang": "xx", "next": "/login"})   # Unbekanntes ändert nichts
    assert WORDS["fr"] in c.get("/login").text


def test_sprache_gehoert_zum_konto(admin, make_user):
    c = make_user("giulia", {"ipmi": 1, "systeme": 2, "anwendungen": 1}, lang="it")
    assert "Ancora nessun sistema con accesso al BMC" in c.get("/ipmi").text or "Sistemi" in c.get("/ipmi").text
    html = c.get("/").text
    assert "Ciao Giulia" in html and "Sistemi" in html and "Applicazioni" in html
    assert "Ancora nessun sistema con accesso via SSH" in c.get("/systeme").text
    assert "Ancora nessuna applicazione" in c.get("/anwendungen").text
    other_user = make_user("carlo", {"ipmi": 1}, lang="it")
    assert "Questo modulo non è abilitato" in other_user.get("/anwendungen").text                 # auch Fehlermeldungen
    # Wahl in der Fusszeile gilt fürs Konto – auch auf einem anderen Gerät
    c.post("/sprache", data={"csrf": c.csrf, "lang": "en", "next": "/"})
    other = TestClient(app, headers={"accept-language": "de"})
    assert login(other, "giulia", "benutzer-passwort").status_code == 303
    assert "Hello Giulia" in other.get("/").text
    # «Wie im Browser» im eigenen Konto
    other.post("/konto", data={"csrf": other.csrf, "action": "profile", "display_name": "Giulia", "lang": ""})
    other.cookies.delete("lang")
    assert "Hallo Giulia" in other.get("/").text
