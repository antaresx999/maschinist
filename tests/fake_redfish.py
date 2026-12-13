"""Nachgestellter BMC mit Redfish über HTTPS, für die Tests. Alle Werte, Namen und Seriennummern sind erfunden.

Der Aufbau der Seiten folgt dem, was BMC mit Redfish 1.11 bis 1.14 liefern (Systems, Chassis mit Thermal und Power,
Managers, Ereignisprotokoll in Seiten). Stellschrauben sind Merkmale des Objekts: ``hot``, ``off``, ``psu_bad``,
``no_power``, ``intrusion``, ``forbidden``, ``garbage``.
"""
import base64
import datetime
import http.server
import json
import ssl
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

USER, PASSWORD = "maschinist", "bmc-Geheim 123!"


def make_certificate(folder, name="bmc"):
    """Ein selbst ausgestelltes Zertifikat, wie es ein BMC mitbringt. Gibt (Zertifikat, Schlüssel) als Dateien zurück."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "nachgestellter BMC")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30)).sign(key, hashes.SHA256()))
    cert_file, key_file = folder / (name + ".crt"), folder / (name + ".key")
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                           serialization.NoEncryption()))
    return cert_file, key_file


class FakeBmc:
    def __init__(self, folder, port=0):
        self.folder, self.port = folder, port
        self.users = {USER: PASSWORD}
        self.hot = self.off = self.psu_bad = self.no_power = self.intrusion = self.forbidden = self.garbage = False
        self.readonly = self.led = self.cleared = False
        self.fan, self.rakp = "Optimal", "Disabled"
        self.ikvm, self.ikvm_uri, self.ikvm_count = True, "", 0      # grafische Konsole: angeboten? eigene Adresse? wie oft gefragt?
        self.boot = {"BootSourceOverrideEnabled": "Disabled", "BootSourceOverrideMode": "Legacy", "BootSourceOverrideTarget": "None"}
        self.writes = []            # die Eingriffe, die angekommen sind: (Art, Adresse, Inhalt)
        self.requests = []          # die Adressen der Anfragen, die angemeldet angekommen sind
        self.attempts = 0           # alle Anfragen, auch abgewiesene
        self.server = self.thread = None

    # ---- Seiten -------------------------------------------------------------- #

    def pages(self):
        ok, bad = {"State": "Enabled", "Health": "OK"}, {"State": "Enabled", "Health": "Critical"}
        on = not self.off
        temp = {"UpperThresholdCritical": 100, "UpperThresholdFatal": 105, "LowerThresholdCritical": 5, "LowerThresholdFatal": 5}
        fan = {"ReadingUnits": "RPM", "LowerThresholdCritical": 400, "UpperThresholdCritical": None, "LowerThresholdFatal": None}
        entries = [
            {"Id": "1", "Created": "2026-11-03T04:12:09+01:00", "EntryCode": "Assert", "SensorType": "OEM", "OemSensorType": "System NIC",
             "Severity": "Warning", "Message": "[LAN-0006] Dedicated LAN Link Down"},
            {"Id": "2", "Created": "2026-11-03T04:15:40+01:00", "EntryCode": "Deassert", "SensorType": "Power Supply", "Severity": "OK",
             "Message": "[PS-0001] Power Supply Failure"},
            {"Id": "3", "Created": "2026-12-01T23:59:59Z", "EntryCode": "Assert", "SensorType": "Session Audit", "Severity": "OK",
             "Message": "[SA-0002] Invalid Username or Password"}]
        verdict = "Critical" if self.intrusion or self.hot or self.psu_bad else "OK"
        return {
            "/redfish/v1/Systems": {"Members": [{"@odata.id": "/redfish/v1/Systems/1"}]},
            "/redfish/v1/Chassis": {"Members": [{"@odata.id": "/redfish/v1/Chassis/1"}]},
            "/redfish/v1/Managers": {"Members": [{"@odata.id": "/redfish/v1/Managers/1"}]},
            "/redfish/v1/Systems/1": {
                "PowerState": "On" if on else "Off", "Status": {"State": "Enabled", "Health": verdict}, "Manufacturer": "Supermicro",
                "Model": "SYS-0000M-MUSTER", "SerialNumber": "S000000MUSTER02", "BiosVersion": "9.9", "IndicatorLED": "Off",
                "ProcessorSummary": {"Count": 2, "Model": "Muster-Prozessor"}, "MemorySummary": {"TotalSystemMemoryGiB": 64},
                "LogServices": {"@odata.id": "/redfish/v1/Systems/1/LogServices"}, "LocationIndicatorActive": self.led,
                "Boot": dict(self.boot, **{"BootSourceOverrideTarget@Redfish.AllowableValues": ["None", "Pxe", "Cd", "Hdd", "BiosSetup"]}),
                # wie bei echter Firmware gesehen: zwei Namen ohne Trennung, «PowerCycle» fehlt
                "Actions": {"#ComputerSystem.Reset": {
                    "target": "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset",
                    "ResetType@Redfish.AllowableValues": ["On", "ForceOff", "GracefulShutdownGracefulRestart", "ForceRestart", "Nmi",
                                                          "ForceOn"]}}},
            "/redfish/v1/Chassis/1": {
                "Model": "X00MUSTER-R", "PartNumber": "CSE-000MUSTER-R", "SerialNumber": "C0000MUSTER002", "Manufacturer": "Supermicro",
                "PowerState": "On" if on else "Off", "Status": {"State": "Enabled", "Health": verdict, "HealthRollup": verdict},
                "PhysicalSecurity": {"IntrusionSensorNumber": 170, "IntrusionSensor": "HardwareIntrusion" if self.intrusion else "Normal"}},
            "/redfish/v1/Chassis/1/Thermal": {
                "Temperatures": [
                    dict(temp, Name="CPU Temp", ReadingCelsius=(101 if self.hot else 44) if on else None, Status=bad if self.hot else ok),
                    {"Name": "Inlet Temp", "ReadingCelsius": None, "Status": {"State": "Absent"}},
                    dict(temp, Name="System Temp", ReadingCelsius=25, Status=ok)],
                "Fans": [
                    dict(fan, Name="FAN1", Reading=5400 if on else 0, Status=ok if on else {"State": "Absent"}),
                    dict(fan, Name="FAN2", Reading=0 if self.hot else 5100, Status=bad if self.hot else ok),
                    dict(fan, Name="FAN4", Reading=0, Status={"State": "Absent"})]},
            "/redfish/v1/Chassis/1/Power": {
                "Voltages": [
                    {"Name": "12V", "ReadingVolts": 12.1, "UpperThresholdCritical": 13.28, "LowerThresholdCritical": 10.8, "Status": ok},
                    {"Name": "5VCC", "ReadingVolts": 5.05, "UpperThresholdCritical": 5.54, "LowerThresholdCritical": 4.57, "Status": ok}],
                "PowerSupplies": [{"Name": "Power Supply Bay 1", "Status": bad if self.psu_bad else ok, "LineInputVoltage": 230,
                                   "PowerInputWatts": 85, "Model": "PWS-MUSTER", "SerialNumber": "P0000MUSTER001"}],
                "PowerControl": [{"Name": "System Power Control", "PowerConsumedWatts": None if self.no_power else 71}]},
            "/redfish/v1/Managers/1": {"ManagerType": "BMC", "FirmwareVersion": "09.08.07", "Model": "MUSTER",
                                       "EthernetInterfaces": {"@odata.id": "/redfish/v1/Managers/1/EthernetInterfaces"}},
            "/redfish/v1/Managers/1/Oem/Supermicro/FanMode": {
                "Mode": self.fan, "Mode@Redfish.AllowableValues": ["Standard", "FullSpeed", "Optimal", "HeavyIO"]},
            "/redfish/v1/Managers/1/Oem/Supermicro/SMCRAKP": {"Mode": self.rakp},
            "/redfish/v1/Managers/1/Oem/Supermicro/IKVM": {"Id": "IKVM", "Current interface": "HTML 5", "URI": self.ikvm_uri or (
                "/redfish/Muster{:04d}Schluessel.IKVM".format(self.ikvm_count))} if self.ikvm else None,
            "/redfish/v1/Managers/1/EthernetInterfaces": {"Members": [{"@odata.id": "/redfish/v1/Managers/1/EthernetInterfaces/1"},
                                                                       {"@odata.id": "/redfish/v1/Managers/1/EthernetInterfaces/ToHost"}]},
            "/redfish/v1/Managers/1/EthernetInterfaces/1": {
                "MACAddress": "02:00:5e:00:53:34", "HostName": None, "VLAN": {"VLANEnable": False, "VLANId": 1},
                "IPv4Addresses": [{"Address": "192.0.2.34", "SubnetMask": "255.255.255.0", "AddressOrigin": "DHCP", "Gateway": "192.0.2.1"}]},
            "/redfish/v1/Systems/1/LogServices/Log1": {"Name": "Health Event Log Service", "Actions": {"#LogService.ClearLog": {
                "target": "/redfish/v1/Systems/1/LogServices/Log1/Actions/LogService.ClearLog"}}},
            "/redfish/v1/Systems/1/LogServices": {"Members": [{"@odata.id": "/redfish/v1/Systems/1/LogServices/Log1"}]},
            "/redfish/v1/Systems/1/LogServices/Log1/Entries": {"Members": [], "Members@odata.count": 0} if self.cleared else {
                "Members": entries[:2], "Members@odata.count": 3,
                "Members@odata.nextLink": "/redfish/v1/Systems/1/LogServices/Log1/Entries?$skip=2"},
            "/redfish/v1/Systems/1/LogServices/Log1/Entries?$skip=2": {"Members": entries[2:], "Members@odata.count": 3},
        }

    # ---- Dienst -------------------------------------------------------------- #

    def start(self, name="bmc"):
        bmc = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def reply(self, status, body):
                data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.path.endswith(".IKVM"):          # die Konsole selbst: ohne Anmeldung, der Schlüssel steht in der Adresse
                    return self.reply(200, b"<html><title>Console Redirection - nachgestellt</title></html>")
                if self.path.endswith("/IKVM"):
                    bmc.ikvm_count += 1
                bmc.attempts += 1
                try:
                    user, _, password = base64.b64decode(self.headers.get("Authorization", "")[6:]).decode("utf-8").partition(":")
                except ValueError:
                    user = password = ""
                if bmc.users.get(user) != password or not user:
                    return self.reply(401, {"error": "unauthorized"})
                if bmc.forbidden:
                    return self.reply(403, {"error": "forbidden"})
                bmc.requests.append(self.path)
                if bmc.garbage:
                    return self.reply(200, b"<html>das ist kein JSON</html>")
                page = bmc.pages().get(self.path)
                return self.reply(200, page) if page is not None else self.reply(404, {"error": "not found"})

            def write(self, method):
                bmc.attempts += 1
                try:
                    user, _, password = base64.b64decode(self.headers.get("Authorization", "")[6:]).decode("utf-8").partition(":")
                except ValueError:
                    user = password = ""
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                if bmc.users.get(user) != password or not user:
                    return self.reply(401, {"error": "unauthorized"})
                if bmc.forbidden or bmc.readonly:
                    return self.reply(403, {"error": "forbidden"})
                bmc.writes.append((method, self.path, body))
                refuse = lambda text: self.reply(400, {"error": {"@Message.ExtendedInfo": [{"Message": text}]}})    # noqa: E731
                if method == "POST" and self.path == "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset":
                    kind = body.get("ResetType")
                    if kind not in ("On", "ForceOn", "ForceOff", "GracefulShutdown", "GracefulRestart", "ForceRestart", "Nmi"):
                        return refuse("The value {} for the property ResetType is not in the list of acceptable values.".format(kind))
                    bmc.off = kind in ("ForceOff", "GracefulShutdown")
                    return self.reply(200, {"Success": {"Message": "Successfully Completed Request"}})
                if method == "PATCH" and self.path == "/redfish/v1/Systems/1":
                    if "Boot" in body:
                        bmc.boot.update(body["Boot"])
                    if "LocationIndicatorActive" in body:
                        bmc.led = bool(body["LocationIndicatorActive"])
                    return self.reply(200, {})
                if method == "PATCH" and self.path == "/redfish/v1/Managers/1/Oem/Supermicro/FanMode":
                    if body.get("Mode") not in ("Standard", "FullSpeed", "Optimal", "HeavyIO"):
                        return refuse("The value {} for the property Mode is not in the list of acceptable values.".format(body.get("Mode")))
                    bmc.fan = body["Mode"]
                    return self.reply(200, {})
                if method == "POST" and self.path == "/redfish/v1/Systems/1/LogServices/Log1/Actions/LogService.ClearLog":
                    bmc.cleared = True
                    return self.reply(200, {})
                if method == "PATCH" and self.path == "/redfish/v1/Chassis/1":
                    if (body.get("PhysicalSecurity") or {}).get("IntrusionSensor") == "Normal":
                        bmc.intrusion = False
                    return self.reply(200, {})
                return self.reply(405, {"error": "method not allowed"})

            def do_POST(self):
                return self.write("POST")

            def do_PATCH(self):
                return self.write("PATCH")

        cert_file, key_file = make_certificate(self.folder, name)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_file, key_file)
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, name="fake-redfish", daemon=True)
        self.thread.start()
        return self

    def stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=5)
        self.server = self.thread = None

    def new_certificate(self):
        """Der BMC bekommt ein neues Zertifikat (oder ein anderes Gerät gibt sich für ihn aus): gleicher Port, anderer Schlüssel."""
        self.stop()
        self.start(name="anderes")
