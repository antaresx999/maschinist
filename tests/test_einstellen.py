"""Etappe E3, zweiter Teil: Einstellungen des BMC – Lüfter-Betriebsart, Verhalten nach Stromausfall, Netzwerk (lesen),
Ereignisprotokoll leeren. Über IPMI und über Redfish."""
from app import bmc, db, ipmi, redfish

from .test_ipmi import server as ipmi_server
from .test_redfish import server as redfish_server
from .test_schalten import device, last_audit, remembered, state      # noqa: F401 (Vorrichtungen)


def test_einstellen_ueber_ipmi(admin, clean, make_user, remembered):      # noqa: F811
    sid = ipmi_server(admin, "Einstellserver")
    url = "/ipmi/{}".format(sid)
    assert bmc.poll(sid) is True
    found = state(sid)
    assert found["settings"]["fan_mode"] == "optimal" and found["settings"]["fan_modes"] == list(ipmi.FAN_MODES)
    assert found["settings"]["network"] == {"source": "DHCP", "address": "192.0.2.21", "mask": "255.255.255.0", "gateway": "192.0.2.1",
                                            "mac": "02:00:5e:00:53:21"}
    assert found["policy"] == "always-off"
    page = admin.get(url).text
    for text in ("Einstellungen des BMC", "Betriebsart der Lüfter", '<option value="optimal" selected>Optimal</option>', "Nach einem Stromausfall",
                 '<option value="always-off" selected>aus bleiben</option>', "Adresse des BMC", "192.0.2.21", "02:00:5e:00:53:21",
                 "Wer es ändert, kann sich aussperren", "Ereignisprotokoll des Geräts leeren"):
        assert text in page, text
    assert "SMC RAKP" not in page                                           # das nennt nur Redfish

    def post(path, **data):
        return admin.post(url + path, data=dict(data, csrf=admin.csrf))

    # Lüfter
    r = post("/luefter", modus="full")
    assert "Die Lüfter laufen jetzt in der Betriebsart «Volle Drehzahl»" in r.text and '<option value="full" selected>' in r.text
    assert " raw 0x30 0x45 0x01 0x01\n" in remembered.read_text() and state(sid)["settings"]["fan_mode"] == "full"
    assert last_audit(sid) == ("bmc_fan", "admin", "full", 1, "Einstellserver")
    post("/luefter", modus="heavyio")
    assert " raw 0x30 0x45 0x01 0x04\n" in remembered.read_text() and state(sid)["settings"]["fan_mode"] == "heavyio"
    assert post("/luefter", modus="turbo").status_code == 400 and post("/luefter").status_code == 400

    # Verhalten nach Stromausfall
    r = post("/stromausfall", verhalten="always-on")
    assert "Nach einem Stromausfall gilt jetzt: immer einschalten." in r.text and '<option value="always-on" selected>' in r.text
    assert " chassis policy always-on\n" in remembered.read_text() and state(sid)["policy"] == "always-on"
    assert last_audit(sid) == ("bmc_policy", "admin", "always-on", 1, "Einstellserver")
    assert post("/stromausfall", verhalten="manchmal").status_code == 400

    # Ereignisprotokoll leeren: im Gerät und in dem, was Maschinist davon gemerkt hat
    with db.get() as conn:
        assert len(bmc.events(conn, sid)) == 5
    r = post("/ereignisse-leeren")
    assert "Das Ereignisprotokoll des Geräts ist geleert" in r.text and "leer oder noch nicht gelesen" in r.text
    assert " sel clear\n" in remembered.read_text() and last_audit(sid) == ("bmc_sel_clear", "admin", "", 1, "Einstellserver")
    with db.get() as conn:
        assert bmc.events(conn, sid) == []
    assert bmc.poll(sid, force=True) is True
    with db.get() as conn:
        assert bmc.events(conn, sid) == []                                    # das Gerät hat keine mehr

    # lesen: Die Werte stehen da, ändern lässt sich nichts
    reader = make_user("einstellungleser", {"ipmi": 1})
    page = reader.get(url).text
    assert "Betriebsart der Lüfter" in page and "192.0.2.21" in page and "Festlegen" not in page and "leeren" not in page
    calls = remembered.read_text().count("\n")
    for path, data in (("/luefter", {"modus": "standard"}), ("/stromausfall", {"verhalten": "previous"}), ("/ereignisse-leeren", {})):
        assert reader.post(url + path, data=dict(data, csrf=reader.csrf)).status_code == 403
        assert admin.post(url + path, data=data).status_code == 400          # ohne Token
    assert remembered.read_text().count("\n") == calls


def test_anderer_hersteller_hat_keine_luefter_betriebsart(admin, clean, remembered, monkeypatch):      # noqa: F811
    monkeypatch.setenv("FAKE_IPMI_VENDOR", "Muster AG")
    sid = ipmi_server(admin, "Fremdfabrikat")
    assert bmc.poll(sid) is True
    found = state(sid)
    assert "fan_modes" not in found["settings"] and found["settings"]["network"]["address"] == "192.0.2.21"
    page = admin.get("/ipmi/{}".format(sid)).text
    assert "Betriebsart der Lüfter" not in page and "Nach einem Stromausfall" in page
    assert admin.post("/ipmi/{}/luefter".format(sid), data={"csrf": admin.csrf, "modus": "full"}).status_code == 400
    assert " raw " not in remembered.read_text()


def test_einstellen_ueber_redfish(admin, clean, device):      # noqa: F811
    device.rakp = "Enabled"
    sid = redfish_server(admin, device, "Redfish-Einsteller")
    url = "/ipmi/{}".format(sid)
    assert bmc.poll(sid) is True
    found = state(sid)
    assert found["settings"] == {"fan_mode": "optimal", "fan_modes": ["standard", "full", "optimal", "heavyio"], "smc_rakp": "Enabled",
                                 "network": {"source": "DHCP", "address": "192.0.2.34", "mask": "255.255.255.0", "gateway": "192.0.2.1",
                                             "mac": "02:00:5e:00:53:34"}}
    assert found["policy"] == ""                                              # das nennt Redfish bei diesen Geräten nicht
    page = admin.get(url).text
    for text in ("Einstellungen des BMC", "Betriebsart der Lüfter", "192.0.2.34", "SMC RAKP", "Enabled",
                 "nimmt der BMC Anmeldungen gewöhnlicher IPMI-Programme nicht an"):
        assert text in page, text
    assert "Nach einem Stromausfall" not in page

    r = admin.post(url + "/luefter", data={"csrf": admin.csrf, "modus": "heavyio"})
    assert device.writes[-1] == ("PATCH", "/redfish/v1/Managers/1/Oem/Supermicro/FanMode", {"Mode": "HeavyIO"})
    assert "Betriebsart «Heavy IO»" in r.text and state(sid)["settings"]["fan_mode"] == "heavyio" and device.fan == "HeavyIO"
    assert last_audit(sid) == ("bmc_fan", "admin", "heavyio", 1, "Redfish-Einsteller")

    r = admin.post(url + "/stromausfall", data={"csrf": admin.csrf, "verhalten": "always-on"})
    assert "bietet dieser BMC auf diesem Weg nicht an" in r.text and last_audit(sid)[0] == "bmc_policy" and last_audit(sid)[3] == 0

    with db.get() as conn:
        assert len(bmc.events(conn, sid)) == 3
    before = len(device.writes)
    r = admin.post(url + "/ereignisse-leeren", data={"csrf": admin.csrf})
    assert device.writes[-1] == ("POST", "/redfish/v1/Systems/1/LogServices/Log1/Actions/LogService.ClearLog", {}) and len(device.writes) == before + 1
    assert "ist geleert" in r.text and last_audit(sid) == ("bmc_sel_clear", "admin", "", 1, "Redfish-Einsteller")
    with db.get() as conn:
        assert bmc.events(conn, sid) == []

    device.readonly = True                                                    # der Benutzer am BMC darf nichts ändern
    r = admin.post(url + "/luefter", data={"csrf": admin.csrf, "modus": "standard"})
    assert "Der BMC hat den Befehl nicht angenommen" in r.text and device.fan == "HeavyIO" and last_audit(sid)[3] == 0


def test_abgelehnt_bei_supermicro_nennt_smc_rakp(admin, clean):
    """Der Fall vom echten Gerät: IPMI lehnt ein richtiges Passwort ab, weil am BMC «SMC RAKP» eingeschaltet ist."""
    sid = ipmi_server(admin, "Abgelehnt", secret="falsches Passwort")
    assert bmc.poll(sid) is False and state(sid)["cause"] == "password"
    page = admin.get("/ipmi/{}".format(sid)).text
    assert "«SMC RAKP» eingeschaltet" in page and "nur der Weg über Redfish" in page


def test_leser_der_einstellungen():
    assert ipmi.is_supermicro({"Manufacturer ID": "10876"}) and not ipmi.is_supermicro({"Manufacturer ID": "343"}) and not ipmi.is_supermicro(None)
    assert redfish.FAN_NAMES["full"] == "FullSpeed" and set(redfish.FAN_NAMES) == set(ipmi.FAN_MODES)
