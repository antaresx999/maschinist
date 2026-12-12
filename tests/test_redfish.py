"""Redfish als zweiter Weg zum BMC – gegen einen nachgestellten BMC über HTTPS (tests/fake_redfish.py)."""
import json
import socket

import pytest

from app import bmc, db, metrics, redfish, systems

from .fake_redfish import PASSWORD, USER, FakeBmc
from .test_systeme import add_bmc, add_system


@pytest.fixture
def device(tmp_path):
    fake = FakeBmc(tmp_path).start()
    yield fake
    fake.stop()
    redfish._paths.clear()


def access_for(fake, **options):
    return {"address": "127.0.0.1", "port": fake.port, "username": USER, "options": options}


def server(admin, fake, name="Server Redfish"):
    sid = add_system(admin, name)
    assert "ist gespeichert" in add_bmc(admin, sid, address="127.0.0.1", port=str(fake.port), protocol="redfish").text
    return sid


def state(system_id):
    with db.get() as conn:
        return bmc.state(conn, system_id)


# --------------------------------------------------------------------------- #
# Leser
# --------------------------------------------------------------------------- #

def test_leser():
    ok = {"State": "Enabled", "Health": "OK"}
    sensors = {s["name"]: s for s in redfish.parse_thermal({
        "Temperatures": [
            {"Name": "CPU Temp", "ReadingCelsius": 51, "UpperThresholdCritical": 97, "UpperThresholdFatal": 102, "LowerThresholdCritical": 4,
             "LowerThresholdFatal": 4, "UpperThresholdNonCritical": None, "Status": ok},
            {"Name": "Inlet Temp", "ReadingCelsius": None, "Status": {"State": "Absent"}},
            {"Name": "Heiss", "ReadingCelsius": 99, "Status": {"State": "Enabled", "Health": "Warning"}}],
        "Fans": [{"Name": "FAN1", "Reading": 7100, "ReadingUnits": "RPM", "LowerThresholdCritical": 400, "Status": ok},
                 {"Name": "FAN4", "Reading": 0, "ReadingUnits": "RPM", "Status": {"State": "Absent"}},       # nicht bestückt: kein «steht»
                 {"Name": "FAN5", "Reading": 0, "ReadingUnits": "RPM", "Status": {"State": "Enabled", "Health": "Critical"}}]})}
    cpu = sensors["CPU Temp"]
    assert (cpu["kind"], cpu["value"], cpu["unit"], cpu["status"]) == ("temperature", 51.0, "degrees C", "ok")
    assert cpu["limits"] == {"lnr": 4.0, "lcr": 4.0, "ucr": 97.0, "unr": 102.0}
    assert (sensors["Inlet Temp"]["status"], sensors["Inlet Temp"]["value"]) == ("na", None) and sensors["Heiss"]["status"] == "nc"
    assert (sensors["FAN1"]["kind"], sensors["FAN1"]["limits"]) == ("fan", {"lcr": 400.0})
    assert sensors["FAN4"]["status"] == "na" and (sensors["FAN5"]["status"], sensors["FAN5"]["value"]) == ("cr", 0.0)
    assert redfish.parse_thermal({}) == []

    found, watts, note = redfish.parse_power({
        "Voltages": [{"Name": "12V", "ReadingVolts": 11.9, "UpperThresholdCritical": 13.1, "Status": ok}],
        "PowerSupplies": [{"Name": "Bay 1", "Status": ok, "LineInputVoltage": 231, "PowerInputWatts": 92, "Model": "PWS-MUSTER"},
                          {"Name": "Bay 2", "Status": {"State": "Enabled", "Health": "Critical"}},
                          {"Name": "Bay 3", "Status": {"State": "Absent"}}],
        "PowerControl": [{"PowerConsumedWatts": 88}]})
    assert watts == 88 and note == "" and found[0]["kind"] == "voltage" and found[0]["limits"] == {"ucr": 13.1}
    assert [(s["name"], s["kind"], s["status"], s["text"]) for s in found[1:]] == [
        ("Bay 1", "supply", "ok", "Enabled, 231 V, 92 W, PWS-MUSTER"), ("Bay 2", "supply", "cr", "Enabled"), ("Bay 3", "supply", "na", "Absent")]
    assert redfish.parse_power({"PowerControl": [{"PowerConsumedWatts": None}]})[1:] == (None, "PowerConsumedWatts: null")
    assert redfish.parse_power({"PowerControl": [{"PowerConsumedWatts": 0}]})[1:] == (None, "PowerConsumedWatts: 0")       # 0 Watt ist kein Messwert
    assert redfish.parse_power({})[1] is None

    events = redfish.parse_events({"Members": [
        {"Id": "1", "Created": "2026-10-04T08:15:00Z", "EntryCode": "Assert", "SensorType": "OEM", "OemSensorType": "System NIC",
         "Message": "[LAN-0005] Dedicated LAN Link Up"},
        {"Id": "41", "Created": "2026-10-09T17:40:30+01:00", "EntryCode": "Deassert", "SensorType": "Session Audit", "Message": "x"},
        {"Id": "42"}]})
    assert events[0] == {"record": "1", "at": "2026-10-04 08:15:00", "sensor": "System NIC", "event": "[LAN-0005] Dedicated LAN Link Up",
                         "direction": "Asserted"}
    assert (events[1]["at"], events[1]["sensor"], events[1]["direction"]) == ("2026-10-09 17:40:30", "Session Audit", "Deasserted")
    assert events[2] == {"record": "42", "at": "", "sensor": "", "event": "", "direction": ""}

    inventory = redfish.parse_inventory(
        {"Manufacturer": "Supermicro", "Model": "SYS-MUSTER", "SerialNumber": "S1", "BiosVersion": "7.7",
         "ProcessorSummary": {"Count": 1, "Model": "Muster-Prozessor"}, "MemorySummary": {"TotalSystemMemoryGiB": 256}},
        {"Model": "X00MUSTER", "PartNumber": "CSE-MUSTER", "SerialNumber": None, "Manufacturer": "Supermicro"}, {"FirmwareVersion": "01.02.03"})
    assert inventory["fru"] == {"Product Manufacturer": "Supermicro", "Product Part Number": "SYS-MUSTER", "Product Serial": "S1",
                                "Board Product": "X00MUSTER", "Chassis Part Number": "CSE-MUSTER"}
    assert inventory["bmc"]["Firmware Revision"] == "01.02.03" and inventory["bmc"]["Manufacturer Name"] == "Supermicro"
    assert inventory["system"] == {"Processors": "1 × Muster-Prozessor", "Memory": "256 GiB", "BIOS": "7.7"}

    fine = {"Status": {"Health": "OK"}}
    assert redfish.health([cpu], fine, fine) == ("ok", [])
    assert redfish.health([sensors["FAN5"]], fine, fine) == ("critical", ["FAN5"])
    # der BMC sieht mehr als die Sensoren – etwa ein geöffnetes Gehäuse
    opened = {"Status": {"Health": "Critical", "HealthRollup": "Critical"}, "PhysicalSecurity": {"IntrusionSensor": "HardwareIntrusion"}}
    assert redfish.health([cpu], {"Status": {"Health": "Critical"}}, opened) == ("critical", ["Chassis Intrusion: HardwareIntrusion"])
    assert redfish.health([cpu], {"Status": {"Health": "Warning"}}, fine) == ("warning", ["System: Warning"])


# --------------------------------------------------------------------------- #
# Verbindung
# --------------------------------------------------------------------------- #

def test_lesen_und_ablehnungen(device):
    found = redfish.read(access_for(device), PASSWORD, want_events=True, want_inventory=True)
    assert (found["power"], found["level"], found["causes"], found["watts"], found["watts_note"]) == ("on", "ok", [], 71, "")
    assert [s["name"] for s in found["sensors"]] == ["CPU Temp", "Inlet Temp", "System Temp", "FAN1", "FAN2", "FAN4", "12V", "5VCC",
                                                     "Power Supply Bay 1"]
    assert [e["record"] for e in found["events"]] == ["1", "2", "3"]                # das Protokoll kommt in Seiten
    assert found["inventory"]["system"]["Memory"] == "64 GiB" and found["chassis"]["Chassis Intrusion"] == "Normal"
    assert len(found["pin"]) == 64 and PASSWORD not in json.dumps(found)
    assert "/redfish/v1/Systems/1/LogServices/Log1/Entries?$skip=2" in device.requests

    before = len(device.requests)                                                    # eine gewöhnliche Runde: vier Seiten
    lean = redfish.read(access_for(device), PASSWORD)
    assert lean["events"] is None and lean["inventory"] is None and len(device.requests) == before + 4

    for user, secret, cause in ((USER, "falsch", "password"), ("fremd", PASSWORD, "password")):
        with pytest.raises(redfish.RedfishError) as info:
            redfish.read(dict(access_for(device), username=user), secret)
        assert info.value.cause == cause and "HTTP 401" in str(info.value)
    device.forbidden = True
    with pytest.raises(redfish.RedfishError) as info:
        redfish.read(access_for(device), PASSWORD)
    assert info.value.cause == "privilege"
    device.forbidden, device.garbage = False, True
    with pytest.raises(redfish.RedfishError) as info:
        redfish.read(access_for(device), PASSWORD)
    assert "nicht mit JSON" in str(info.value) and info.value.cause == ""
    device.garbage = False

    with socket.socket() as probe:                                                   # ein Port, an dem niemand lauscht
        probe.bind(("127.0.0.1", 0))
        closed = probe.getsockname()[1]
    with pytest.raises(redfish.RedfishError) as info:
        redfish.read({"address": "127.0.0.1", "port": closed, "username": USER, "options": {}}, PASSWORD)
    assert info.value.cause == "silent"


def test_zertifikat_wird_gemerkt(device):
    """Das Passwort geht nur an ein Gerät, das dasselbe Zertifikat zeigt wie beim ersten Mal."""
    pin = redfish.read(access_for(device), PASSWORD)["pin"]
    assert redfish.read(access_for(device, tls_pin=pin), PASSWORD)["pin"] == pin
    device.new_certificate()
    attempts = device.attempts
    with pytest.raises(redfish.RedfishError) as info:
        redfish.read(access_for(device, tls_pin=pin), PASSWORD)
    assert info.value.cause == "cert" and device.attempts == attempts               # keine Anfrage, also auch kein Passwort
    assert redfish.read(access_for(device), PASSWORD)["pin"] != pin                  # ohne gemerktes Zertifikat: neu merken


# --------------------------------------------------------------------------- #
# Abfrage und Seiten
# --------------------------------------------------------------------------- #

def test_abfrage_ueber_redfish(admin, clean, device):
    sid = server(admin, device)
    with db.get() as conn:
        entry = systems.accesses(conn, sid)["bmc"]
    assert (entry["port"], entry["opts"]["protocol"]) == (device.port, "redfish")
    assert bmc.poll(sid) is True
    found = state(sid)
    assert (found["level"], found["power"], found["watts"], found["protocol"], found["cause"]) == ("ok", "on", 71, "redfish", "")
    groups = bmc.grouped_sensors(found)
    assert list(groups["analog"]) == ["temperature", "fan", "voltage"] and [s["name"] for s in groups["absent"]] == ["Inlet Temp", "FAN4"]
    assert [(s["name"], s["text"]) for s in groups["supplies"]] == [("Power Supply Bay 1", "Enabled, 230 V, 85 W, PWS-MUSTER")]
    with db.get() as conn:
        assert "ipmi:CPU Temp" in metrics.metrics(conn, sid) and "ipmi:Stromaufnahme" in metrics.metrics(conn, sid)
        assert [e["record"] for e in bmc.events(conn, sid)] == ["3", "2", "1"]
        pin = systems.accesses(conn, sid)["bmc"]["opts"]["tls_pin"]                  # beim ersten Mal gemerkt
        changed = systems.accesses(conn, sid)["bmc"]["changed_at"]
    assert len(pin) == 64

    device.requests.clear()                                                           # die nächste Runde: ohne Ereignisse und Hardware
    assert bmc.poll(sid) is True and not [p for p in device.requests if "LogServices" in p or "Managers" in p]

    page = admin.post("/ipmi/{}".format(sid), data={"csrf": admin.csrf}).text
    for text in ("Der BMC ist abgefragt", "Redfish", "CPU Temp", "44 °C", "&lt; 5 · &gt; 100", "5400 RPM", "&lt; 400", "12.1 V",
                 "Power Supply Bay 1", "Enabled, 230 V, 85 W, PWS-MUSTER", "71 W", "[LAN-0006] Dedicated LAN Link Down", "System NIC",
                 "2026-12-01 23:59:59", "X00MUSTER-R", "2 × Muster-Prozessor", "64 GiB", "09.08.07"):
        assert text in page, text
    assert "Redfish" in admin.get("/admin/systeme/{}".format(sid)).text

    device.hot = True
    assert bmc.poll(sid) is True and state(sid)["level"] == "critical" and state(sid)["causes"][:2] == ["CPU Temp", "FAN2"]
    device.hot, device.intrusion = False, True
    assert bmc.poll(sid) is True and state(sid)["causes"] == ["Chassis Intrusion: HardwareIntrusion"]
    assert "Chassis Intrusion: HardwareIntrusion" in admin.get("/ipmi/{}".format(sid)).text
    device.intrusion, device.psu_bad = False, True
    assert bmc.poll(sid) is True and state(sid)["causes"][0] == "Power Supply Bay 1"
    device.psu_bad, device.no_power = False, True
    assert bmc.poll(sid) is True and state(sid)["watts"] is None
    assert "nicht verfügbar – PowerConsumedWatts: null" in admin.get("/ipmi/{}".format(sid)).text
    device.no_power, device.off = False, True
    assert bmc.poll(sid) is True and (state(sid)["power"], state(sid)["level"]) == ("off", "ok")
    device.off = False

    # abgelehnt: gleiche Pause wie bei IPMI, damit der BMC das Konto nicht sperrt
    device.users[USER] = "inzwischen geändert"
    with db.get() as conn:
        conn.execute("UPDATE accesses SET changed_at=datetime('now', '-1 hour') WHERE system_id=?", (sid,))
    attempts = device.attempts
    assert bmc.poll(sid) is False and (state(sid)["cause"], state(sid)["level"]) == ("password", "denied")
    assert device.attempts == attempts + 1 and bmc.poll(sid) is None and device.attempts == attempts + 1
    assert "Der BMC lehnt das Passwort ab" in admin.get("/ipmi/{}".format(sid)).text
    device.users[USER] = PASSWORD
    assert bmc.poll(sid, force=True) is True

    # ein anderes Zertifikat: kein Passwort an dieses Gerät, bis der Zugang neu gespeichert ist
    device.new_certificate()
    attempts = device.attempts
    assert bmc.poll(sid) is False and state(sid)["cause"] == "cert" and device.attempts == attempts
    assert "ein anderes Zertifikat als beim ersten Mal" in admin.get("/ipmi/{}".format(sid)).text
    add_bmc(admin, sid, address="127.0.0.1", port=str(device.port), protocol="redfish", secret="")
    assert bmc.poll(sid) is True
    with db.get() as conn:
        again = systems.accesses(conn, sid)["bmc"]
    assert again["opts"]["tls_pin"] != pin and again["changed_at"] >= changed


def test_wechsel_des_wegs(admin, clean, device):
    """Von IPMI zu Redfish: Die Messwerte laufen weiter, die Ereignisse werden neu gelesen statt gemischt."""
    sid = add_system(admin, "Wechsler")
    add_bmc(admin, sid, address="192.0.2.7")                                         # IPMI, nachgestelltes ipmitool
    assert bmc.poll(sid) is True and state(sid)["protocol"] == "ipmi"
    with db.get() as conn:
        assert len(bmc.events(conn, sid)) == 5 and systems.accesses(conn, sid)["bmc"]["port"] == 623
    add_bmc(admin, sid, address="127.0.0.1", port=str(device.port), protocol="redfish", secret="")
    assert bmc.poll(sid) is True and state(sid)["protocol"] == "redfish"
    with db.get() as conn:
        assert [e["record"] for e in bmc.events(conn, sid)] == ["3", "2", "1"]
        assert bmc.state(conn, sid)["inventory"]["system"]["Memory"] == "64 GiB"
        assert conn.execute("SELECT COUNT(DISTINCT at) FROM samples WHERE system_id=? AND metric='ipmi:12V'", (sid,)).fetchone()[0] >= 1


def test_port_folgt_dem_weg(admin, clean):
    sid = add_system(admin, "Ports")

    def port_after(**form):
        assert "ist gespeichert" in add_bmc(admin, sid, **form).text
        with db.get() as conn:
            return systems.accesses(conn, sid)["bmc"]["port"]

    assert port_after() == 623 and port_after(protocol="redfish", port="623", secret="") == 443       # der übliche Port des anderen Wegs
    assert port_after(protocol="ipmi", port="443", secret="") == 623
    assert port_after(protocol="redfish", port="8443", secret="") == 8443                             # ein eigener Port bleibt
    assert port_after(protocol="redfish", port="", secret="") == 443
    with db.get() as conn:
        assert systems.accesses(conn, sid)["bmc"]["opts"]["protocol"] == "redfish"
    add_bmc(admin, sid, protocol="telnet", secret="")                                                  # Unbekanntes wird nicht gespeichert
    with db.get() as conn:
        assert "protocol" not in systems.accesses(conn, sid)["bmc"]["opts"]
