"""Etappe E14: die Übersicht – je System, was BMC, Betriebssystem, Gerät über SNMP, Erreichbarkeit und Anwendungen
zuletzt gemeldet haben. Gegen die nachgestellten Geräte der anderen Tests."""
import re

from app import apps, bmc, board, db, hosts, nas, reach

from .fake_ssh import APP_UNIT
from .test_anwendungen import make
from .test_hosts import add_ssh, trust
from .test_ipmi import server as with_bmc
from .test_nas import device
from .test_plaene import make as make_plan
from .test_systeme import add_system


def card(text, name):
    """Die Karte eines Systems auf der Übersicht – ihr Text bis zum Ende der Karte."""
    found = re.search(r'<div class="card board state-(\w+)">\s*<div class="tile-head">\s*<h2>{}</h2>(.*?)\n  </div>\n'.format(re.escape(name)), text, re.S)
    assert found, name
    return found.group(1), found.group(2)


def order(text):
    return re.findall(r'<div class="card board state-\w+">\s*<div class="tile-head">\s*<h2>([^<]+)</h2>', text)


def test_leer_und_ohne_zugang(admin, clean, make_user):
    start = admin.get("/").text
    assert "Hallo Administrator" in start and 'class="stats"' not in start and "card board" not in start and ">Module<" in start
    sid = add_system(admin, "Nackt")
    start = admin.get("/").text
    state, body = card(start, "Nackt")
    assert state == "pending" and "noch offen" in body and "noch kein Zugang eingerichtet" in body and 'href="/admin/systeme/{}"'.format(sid) in body
    assert "<b>1</b><span>Systeme</span>" in start and "in Ordnung: 0" in start
    # wer es nicht einrichten kann, sieht ein System ohne Zugang nicht – und ohne Rechte gar nichts
    assert "Nackt" not in make_user("uebersichtleser", {"ipmi": 1}).get("/").text
    nobody = make_user("uebersichtohne").get("/").text
    assert "Noch kein Modul freigegeben" in nobody and "card board" not in nobody and ">Module<" not in nobody


def test_alle_quellen_und_rechte(admin, clean, make_user, monkeypatch, tmp_path):
    monkeypatch.setenv("FAKE_SSH_STATE", str(tmp_path / "server.json"))
    both = with_bmc(admin, "Kiste")                 # ein System mit BMC und Betriebssystem
    add_ssh(admin, both)
    trust(admin, both)
    store = device(admin, "Speicher")
    wiki = make(admin, "Wiki", both, unit=APP_UNIT)
    make(admin, "Zweite", both, unit="gibt-es-nicht.service")
    bmc.poll(both, force=True), hosts.poll(both, force=True), nas.poll(store, force=True), apps.poll_system(both)
    with db.get() as conn:
        host, box = hosts.state(conn, both), nas.state(conn, store)
    start = admin.get("/").text
    state, body = card(start, "Kiste")
    kinds = re.findall(r"<b>(BMC|Betriebssystem|Gerät über SNMP|Erreichbarkeit|Anwendungen)</b>", body)
    assert kinds == ["BMC", "Betriebssystem", "Anwendungen"]                    # immer in derselben Reihenfolge
    assert 'href="/ipmi/{}"'.format(both) in body and 'href="/systeme/{}"'.format(both) in body and 'href="/anwendungen"' in body
    assert "eingeschaltet" in body and " W" in body and " °C" in body
    assert "Arbeitsspeicher {:.0f} %".format(host["data"]["mem"]["percent"]) in body and "vollste Platte" in body
    assert "Updates: {} (Sicherheit: {})".format(host["n_open"], host["n_security"]) in body and host["n_open"] and host["n_security"]
    assert "2 überwacht" in body and "Zweite" in body and "Wiki" not in body       # genannt wird, was nicht in Ordnung ist
    assert state == "critical" and "gestört" in body                              # das schlechteste Urteil zählt: ein Dienst läuft nicht
    state, body = card(start, "Speicher")
    assert state == "ok" and "Gerät über SNMP" in body and 'href="/systeme/geraete/{}"'.format(store) in body
    assert "{} °C".format(box["data"]["status"]["temperature"]) in body and "vollstes Volume" in body
    assert order(start) == ["Kiste", "Speicher"]                                   # was Befund hat, steht vorn
    for figure in ("<b>2</b><span>Systeme</span>", "in Ordnung: 1", "<b>1</b><span>mit Befund</span>", "gestört: 1 · auffällig: 0",
                   "<b>{}</b><span>Updates offen</span>".format(host["n_open"]), "<b>2</b><span>Anwendungen</span>", "gestört oder auffällig: 1"):
        assert figure in start, figure
    # eine Anwendung allein führt gleich auf ihre Seite
    with db.get() as conn:
        apps.delete(conn, next(a["id"] for a in apps.overview(conn) if a["name"] == "Zweite"))
    start = admin.get("/").text
    state, body = card(start, "Kiste")
    assert state == "ok" and 'href="/anwendungen/{}"'.format(wiki) in body and "1 überwacht" in body and order(start) == ["Kiste", "Speicher"]
    # der BMC antwortet nicht mehr; die Platte läuft voll
    monkeypatch.setenv("FAKE_IPMI_DOWN", "1")
    monkeypatch.setenv("FAKE_SSH_FULL", "1")
    bmc.poll(both, force=True), hosts.poll(both, force=True)
    state, body = card(admin.get("/").text, "Kiste")
    assert state == "critical" and "keine Antwort" in body and "eingeschaltet" not in body and "kritisch" in body
    # Rechte: Jeder sieht nur die Quellen der Module, die er lesen darf
    seen = make_user("uebersichtapps", {"anwendungen": 1}).get("/").text
    state, body = card(seen, "Kiste")
    assert state == "ok" and "Anwendungen" in body and "BMC" not in body and "Betriebssystem" not in body
    assert "Speicher" not in seen and "Updates offen" not in seen and "<b>1</b><span>Systeme</span>" in seen and "Sicherung" not in seen
    seen = make_user("uebersichtipmi", {"ipmi": 1}).get("/").text
    state, body = card(seen, "Kiste")
    assert state == "critical" and "BMC" in body and "Betriebssystem" not in body and "Speicher" not in seen
    assert ">Anwendungen</span>" not in seen and "Updates offen" not in seen
    seen = make_user("uebersichtsysteme", {"systeme": 1}).get("/").text
    assert order(seen) == ["Kiste", "Speicher"] and "BMC" not in card(seen, "Kiste")[1] and "<b>{}</b><span>Updates offen</span>".format(host["n_open"]) in seen


def test_erreichbarkeit_und_demnaechst(admin, clean, monkeypatch):
    sid = add_system(admin, "Dienst", "127.0.0.1", watch_form="1", watch_ping="1", watch_ports="8, 9")
    state, body = card(admin.get("/").text, "Dienst")
    assert state == "pending" and "Erreichbarkeit" in body and "noch nicht abgefragt" in body
    monkeypatch.setattr(reach, "ping", lambda address: True)
    monkeypatch.setattr(reach, "tcp", lambda address, port: port == 8)
    reach.poll(sid)
    state, body = card(admin.get("/").text, "Dienst")
    assert state == "critical" and "Port zu: 9" in body and "kein Ping" not in body
    monkeypatch.setattr(reach, "tcp", lambda address, port: True)
    reach.poll(sid)
    assert card(admin.get("/").text, "Dienst")[0] == "ok"
    monkeypatch.setattr(reach, "ping", lambda address: False)
    reach.poll(sid)
    state, body = card(admin.get("/").text, "Dienst")
    assert state == "critical" and "kein Ping" in body
    # ein Plan mit Zeitplan steht unter «Demnächst»
    assert "Demnächst" not in admin.get("/").text
    add_ssh(admin, sid)
    trust(admin, sid)
    make_plan(admin, "Nachts", {sid: 1}, scheduled="1", start_at="02:00", **{"day_{}".format(d): "1" for d in range(7)})
    start = admin.get("/").text
    assert "Demnächst und zuletzt" in start and ">Nachts</a>" in start and " 02:00</b>" in start


def test_stufen():
    assert [board.step(level) for level in ("ok", "pending", "unknown", "warning", "critical", "down", "denied", "unconfirmed", "neu")] == [
        "ok", "pending", "pending", "warning", "critical", "critical", "critical", "critical", "pending"]
