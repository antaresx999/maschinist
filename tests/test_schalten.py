"""Etappe E3, erster Teil: Server über den BMC schalten, Startgerät, Lampe – über IPMI und über Redfish."""
import pytest

from app import bmc, db, redfish

from .fake_redfish import FakeBmc
from .test_ipmi import server as ipmi_server
from .test_redfish import server as redfish_server


@pytest.fixture
def remembered(tmp_path, monkeypatch):
    """Das nachgestellte ipmitool merkt sich, was geschaltet wurde, und schreibt jeden Aufruf mit."""
    monkeypatch.setenv("FAKE_IPMI_STATE", str(tmp_path / "zustand.json"))
    log = tmp_path / "aufrufe.txt"
    log.write_text("")
    monkeypatch.setenv("FAKE_IPMI_LOG", str(log))
    return log


@pytest.fixture
def device(tmp_path):
    fake = FakeBmc(tmp_path).start()
    yield fake
    fake.stop()
    redfish._paths.clear()


def state(system_id):
    with db.get() as conn:
        return bmc.state(conn, system_id)


def last_audit(system_id):
    with db.get() as conn:
        row = conn.execute("SELECT action, username, detail, ok, system_name FROM audit WHERE system_id=? ORDER BY id DESC LIMIT 1", (system_id,)).fetchone()
        return tuple(row) if row else None


def switch(client, system_id, action, name=None):
    data = {"csrf": client.csrf, "aktion": action}
    if name is not None:
        data["name"] = name
    return client.post("/ipmi/{}/schalten".format(system_id), data=data)


def test_schalten_ueber_ipmi(admin, clean, make_user, remembered):
    sid = ipmi_server(admin, "Schaltserver")
    url = "/ipmi/{}".format(sid)
    assert "nach der ersten gelungenen Abfrage" in admin.get(url).text                  # noch nie gelesen: nichts zu schalten
    assert admin.get(url + "/schalten?aktion=off").status_code == 404
    assert bmc.poll(sid) is True
    page = admin.get(url).text
    for text in ("Schalten und Starten", "Einschalten", "Herunterfahren", "Hart ausschalten", "Reset", "Aus und wieder ein",
                 "Startgerät für den nächsten Start", "Lampe zum Auffinden", "Lampe an", "nach vier Minuten von selbst"):
        assert text in page, text
    assert "Gehäusekontakt zurücksetzen" not in page

    # Bestätigung: Was den Server anhält, verlangt den eingetippten Namen
    form = admin.get(url + "/schalten?aktion=off").text
    assert "Hart ausschalten: Schaltserver" in form and "als zöge man den Stecker" in form and 'name="name" required' in form
    assert 'name="name"' not in admin.get(url + "/schalten?aktion=on").text
    assert admin.get(url + "/schalten?aktion=quatsch").status_code == 404
    calls = remembered.read_text().count("\n")
    events = last_audit(sid)
    for wrong in ("", "Schaltserve", "anderer"):
        r = switch(admin, sid, "off", wrong)
        assert r.status_code == 400 and "stimmt nicht. Es wurde nichts gesendet" in r.text
    assert remembered.read_text().count("\n") == calls and last_audit(sid) == events and state(sid)["power"] == "on"

    r = switch(admin, sid, "off", "  schaltserver ")                                     # Gross- und Kleinschreibung zählen nicht
    assert "«Hart ausschalten» ist an den BMC gegangen" in r.text
    assert " chassis power off\n" in remembered.read_text() and state(sid)["power"] == "off"
    assert last_audit(sid) == ("bmc_power", "admin", "off", 1, "Schaltserver")
    assert "«Einschalten» ist an den BMC gegangen" in switch(admin, sid, "on").text and state(sid)["power"] == "on"
    for action in ("soft", "reset", "cycle"):
        assert "ist an den BMC gegangen" in switch(admin, sid, action, "Schaltserver").text
        assert " chassis power {}\n".format(action) in remembered.read_text() and last_audit(sid)[2] == action
    assert state(sid)["power"] == "on"
    assert switch(admin, sid, "quatsch", "Schaltserver").status_code == 400
    assert admin.post(url + "/schalten", data={"aktion": "on"}).status_code == 400       # ohne Token

    # Startgerät
    def boot(**data):
        return admin.post(url + "/start", data=dict(data, csrf=admin.csrf))

    assert "Für den nächsten Start ist festgelegt: Netzwerk (PXE)." in boot(geraet="pxe", modus="uefi").text
    assert remembered.read_text().endswith(" chassis bootdev pxe options=efiboot\n") or " chassis bootdev pxe options=efiboot\n" in remembered.read_text()
    assert last_audit(sid) == ("bmc_boot", "admin", "pxe (UEFI)", 1, "Schaltserver")
    boot(geraet="bios", modus="legacy")
    assert " chassis bootdev bios\n" in remembered.read_text() and last_audit(sid)[2] == "bios (Legacy)"
    boot(geraet="none")
    assert " chassis bootdev none\n" in remembered.read_text() and last_audit(sid)[2] == "none"
    assert boot(geraet="diskette").status_code == 400

    # Lampe
    assert "Die Lampe ist an." in admin.post(url + "/lampe", data={"csrf": admin.csrf, "an": "1"}).text
    assert " chassis identify 240\n" in remembered.read_text() and last_audit(sid) == ("bmc_identify", "admin", "on", 1, "Schaltserver")
    assert "Die Lampe ist aus." in admin.post(url + "/lampe", data={"csrf": admin.csrf, "an": "0"}).text
    assert " chassis identify 0\n" in remembered.read_text()

    # der Gehäusekontakt lässt sich über IPMI nicht zurücksetzen
    r = admin.post(url + "/gehaeuse", data={"csrf": admin.csrf})
    assert "bietet dieser BMC auf diesem Weg nicht an" in r.text and last_audit(sid)[0] == "bmc_rearm" and last_audit(sid)[3] == 0

    # Rechte: lesen genügt nicht
    reader, nobody = make_user("nurlesen", {"ipmi": 1}), make_user("garnichts", {"systeme": 2})
    assert "Schalten und Starten" not in reader.get(url).text
    calls = remembered.read_text().count("\n")
    for client in (reader, nobody):
        assert client.get(url + "/schalten?aktion=on").status_code == 403
        assert switch(client, sid, "off", "Schaltserver").status_code == 403
        for path, data in (("/start", {"geraet": "pxe"}), ("/lampe", {"an": "1"}), ("/gehaeuse", {})):
            assert client.post(url + path, data=dict(data, csrf=client.csrf)).status_code == 403
    assert remembered.read_text().count("\n") == calls
    writer = make_user("darfschalten", {"ipmi": 2})
    assert "Schalten und Starten" in writer.get(url).text and "ist an den BMC gegangen" in switch(writer, sid, "on").text
    assert last_audit(sid)[:2] == ("bmc_power", "darfschalten")
    assert admin.get("/ipmi/99999/schalten?aktion=on").status_code == 404


def test_bmc_lehnt_den_befehl_ab(admin, clean, remembered):
    """Der Benutzer am BMC darf nur lesen: Der Befehl scheitert, und das steht so im Protokoll."""
    sid = ipmi_server(admin, "Nur Lesen", privilege="USER")
    assert bmc.poll(sid) is True
    r = switch(admin, sid, "reset", "Nur Lesen")
    assert "Der BMC hat den Befehl nicht angenommen" in r.text and "Insufficient privilege level" in r.text
    event = last_audit(sid)
    assert event[0] == "bmc_power" and event[3] == 0 and event[2].startswith("reset: ") and "Insufficient privilege" in event[2]
    assert "misslungen" in admin.get("/admin/protokoll?aktion=bmc_power").text


def test_schalten_ueber_redfish(admin, clean, device):
    sid = redfish_server(admin, device, "Redfish-Schalter")
    url = "/ipmi/{}".format(sid)
    assert bmc.poll(sid) is True
    page = admin.get(url).text
    assert "Hart ausschalten" in page and "Aus und wieder ein" not in page              # was der BMC nicht anbietet, steht nicht da
    assert state(sid)["can"] == {"power": ["on", "soft", "off", "reset"], "rearm": False}
    assert admin.get(url + "/schalten?aktion=cycle").status_code == 404 and switch(admin, sid, "cycle", "Redfish-Schalter").status_code == 400

    # sanft herunterfahren: Der BMC nennt den Namen nur zusammengeklebt – gesendet wird der richtige, genau einmal
    assert "ist an den BMC gegangen" in switch(admin, sid, "soft", "Redfish-Schalter").text
    assert device.writes == [("POST", "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset", {"ResetType": "GracefulShutdown"})]
    assert state(sid)["power"] == "off" and last_audit(sid) == ("bmc_power", "admin", "soft", 1, "Redfish-Schalter")
    switch(admin, sid, "on")
    assert device.writes[-1][2] == {"ResetType": "On"} and state(sid)["power"] == "on"
    switch(admin, sid, "reset", "Redfish-Schalter")
    assert device.writes[-1][2] == {"ResetType": "ForceRestart"} and len(device.writes) == 3

    r = admin.post(url + "/start", data={"csrf": admin.csrf, "geraet": "pxe", "modus": "uefi"})
    assert device.writes[-1] == ("PATCH", "/redfish/v1/Systems/1", {"Boot": {
        "BootSourceOverrideEnabled": "Once", "BootSourceOverrideTarget": "Pxe", "BootSourceOverrideMode": "UEFI"}})
    assert "Zurzeit festgelegt: Netzwerk (PXE)." in r.text and state(sid)["boot"] == "pxe"
    admin.post(url + "/start", data={"csrf": admin.csrf, "geraet": "none"})
    assert device.writes[-1][2] == {"Boot": {"BootSourceOverrideEnabled": "Disabled", "BootSourceOverrideTarget": "None"}}
    assert state(sid)["boot"] == "none"

    r = admin.post(url + "/lampe", data={"csrf": admin.csrf, "an": "1"})
    assert device.writes[-1][2] == {"LocationIndicatorActive": True} and "<b>leuchtet</b>" in r.text and state(sid)["led"] is True
    assert "nach vier Minuten von selbst" not in r.text                                 # über Redfish bleibt sie an, bis man sie ausschaltet
    admin.post(url + "/lampe", data={"csrf": admin.csrf, "an": "0"})
    assert state(sid)["led"] is False

    # Gehäuse geöffnet: Der Kontakt lässt sich zurücksetzen – danach gilt der Server wieder als in Ordnung
    device.intrusion = True
    assert bmc.poll(sid) is True and state(sid)["level"] == "critical" and state(sid)["can"]["rearm"]
    assert "Gehäusekontakt zurücksetzen" in admin.get(url).text
    r = admin.post(url + "/gehaeuse", data={"csrf": admin.csrf})
    assert "Der Gehäusekontakt ist zurückgesetzt" in r.text and state(sid)["level"] == "ok" and not state(sid)["can"]["rearm"]
    assert last_audit(sid) == ("bmc_rearm", "admin", "", 1, "Redfish-Schalter")

    # der Benutzer am BMC darf nichts ändern
    device.readonly = True
    before = len(device.writes)
    r = switch(admin, sid, "off", "Redfish-Schalter")
    assert "Der BMC hat den Befehl nicht angenommen" in r.text and "HTTP 403" in r.text
    assert len(device.writes) == before and state(sid)["power"] == "on" and last_audit(sid)[3] == 0


def test_namen_der_schaltarten():
    def system(*offered):
        return {"Actions": {"#ComputerSystem.Reset": {"target": "/x", "ResetType@Redfish.AllowableValues": list(offered)}}}

    usual = system("On", "ForceOff", "GracefulShutdown", "GracefulRestart", "ForceRestart", "PowerCycle")
    assert [redfish.reset_name(usual, a) for a in ("on", "soft", "off", "reset", "cycle")] == [
        "On", "GracefulShutdown", "ForceOff", "ForceRestart", "PowerCycle"]
    glued = system("ForceOn", "ForceOff", "GracefulShutdownGracefulRestart")
    assert [redfish.reset_name(glued, a) for a in ("on", "soft", "off", "reset", "cycle")] == ["ForceOn", "GracefulShutdown", "ForceOff", None, None]
    assert redfish.abilities(glued, {}) == {"power": ["on", "soft", "off"], "rearm": False}
    assert redfish.abilities({}, {"PhysicalSecurity": {"IntrusionSensor": "HardwareIntrusion"}}) == {"power": [], "rearm": True}
    assert redfish.abilities(usual, {"PhysicalSecurity": {"IntrusionSensor": "Normal"}})["rearm"] is False
