"""Redfish: der zweite Weg zum BMC, über HTTPS.

Redfish ist die Web-Schnittstelle, die neuere BMC neben IPMI anbieten (und manche statt IPMI zuverlässig). Maschinist
liest darüber dasselbe wie über IPMI – Stromzustand, Sensoren mit Grenzwerten, Netzteile, Stromaufnahme, Ereignisse,
Hardware – und gibt es in derselben Form zurück wie ``ipmi``; so brauchen Abfrage und Seiten keinen zweiten Weg.

Das Zertifikat eines BMC ist fast immer selbst ausgestellt und lässt sich nicht gegen eine Stelle prüfen. Maschinist
merkt sich darum beim ersten Mal seinen Fingerabdruck und sendet das Passwort später nur noch einem Gerät, das
dasselbe Zertifikat zeigt (wie bei einem SSH-Schlüssel). Der Vergleich geschieht vor der Anmeldung.
"""
import base64
import hashlib
import http.client
import json
import re
import ssl

from . import ipmi

TIMEOUT = 20
PAGES = 20                  # so viele Seiten des Ereignisprotokolls werden höchstens gelesen
HEALTH = {"OK": "ok", "Warning": "nc", "Critical": "cr"}
GONE = ("Absent", "Disabled", "UnavailableOffline", "StandbyOffline")      # der Sensor ist nicht bestückt oder ruht

# Wo ein BMC seine Teile hat, ändert sich nicht: einmal nachsehen genügt. {(Rechner, Port): {"system", "chassis", "manager"}}
_paths = {}


class RedfishError(ipmi.IpmiError):
    """Die Abfrage über Redfish ist gescheitert. ``cause`` wie bei IPMI, dazu 'cert' (anderes Zertifikat als bisher)."""

    def __init__(self, text, cause=""):
        super().__init__(text)
        self.cause = cause


class Session:
    """Eine Verbindung zum BMC für die Abfragen einer Runde."""

    def __init__(self, access, secret):
        self.host, self.port = access["address"], int(access.get("port") or 443)
        self.pin = (access.get("options") or {}).get("tls_pin") or ""
        self.fingerprint = ""
        token = base64.b64encode("{}:{}".format(access["username"], secret).encode("utf-8")).decode()
        self.headers = {"Authorization": "Basic " + token, "Accept": "application/json"}
        self.conn = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        if self.conn:
            try:
                self.conn.close()
            except OSError:
                pass
        self.conn = None

    def _connect(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE      # selbst ausgestellt: geprüft wird der gemerkte Fingerabdruck
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=TIMEOUT, context=context)
        try:
            conn.connect()
            self.fingerprint = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        except (OSError, ssl.SSLError, ValueError) as exc:
            conn.close()
            silent = isinstance(exc, (TimeoutError, ConnectionError)) and not isinstance(exc, ssl.SSLError)
            raise RedfishError("Keine Verbindung über HTTPS: {}".format(exc), "silent" if silent else "")
        if self.pin and self.pin != self.fingerprint:      # vor der Anmeldung: Das Passwort geht nur an das bekannte Gerät
            conn.close()
            raise RedfishError("Der BMC zeigt ein anderes Zertifikat als bisher.", "cert")
        self.conn = conn

    def _exchange(self, method, path, payload=None):
        """Eine Anfrage, eine Antwort: (Status, Inhalt). Hat der BMC die Verbindung geschlossen, wird sie einmal neu
        aufgebaut – aber nur vor dem Senden: Ein Eingriff geht nie zweimal hinaus."""
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = dict(self.headers, **({"Content-Type": "application/json"} if data is not None else {}))
        for attempt in (1, 2):
            if not self.conn:
                self._connect()
            try:
                self.conn.request(method, path, body=data, headers=headers)
            except (http.client.HTTPException, OSError, ssl.SSLError) as exc:
                self.close()
                if attempt == 2:
                    raise RedfishError("Die Verbindung ist abgebrochen: {}".format(exc))
                continue
            try:
                response = self.conn.getresponse()
                return response.status, response.read()
            except (http.client.HTTPException, OSError, ssl.SSLError) as exc:
                self.close()
                if attempt == 2 or method != "GET":       # ob der Eingriff ankam, ist ungewiss: nicht wiederholen
                    raise RedfishError("Die Verbindung ist abgebrochen: {}".format(exc))

    def _refused(self, status):
        if status == 401:
            raise RedfishError("Der BMC lehnt die Anmeldung ab (HTTP 401).", "password")
        if status == 403:
            raise RedfishError("Dem Benutzer fehlt am BMC das Recht dafür (HTTP 403).", "privilege")

    def send(self, method, path, payload):
        """Ein Eingriff (POST oder PATCH). Wirft RedfishError mit den Worten des BMC, wenn er ihn nicht annimmt."""
        status, body = self._exchange(method, path, payload)
        self._refused(status)
        if status not in (200, 201, 202, 204):
            raise RedfishError("Der BMC nimmt das nicht an (HTTP {}). {}".format(status, _complaint(body)).strip())

    def get(self, path):
        """Liest eine Seite und gibt sie als dict zurück. Wirft RedfishError."""
        status, body = self._exchange("GET", path)
        self._refused(status)
        if status != 200:
            raise RedfishError("Der BMC antwortet auf {} mit HTTP {}.".format(path, status))
        try:
            data = json.loads(body.decode("utf-8"))
        except ValueError:
            raise RedfishError("Der BMC antwortet auf {} nicht mit JSON.".format(path))
        if not isinstance(data, dict):
            raise RedfishError("Der BMC antwortet auf {} mit etwas Unerwartetem.".format(path))
        return data


def _complaint(body):
    """Was der BMC zu einer abgewiesenen Anfrage sagt, in seinen Worten."""
    try:
        error = json.loads(body.decode("utf-8")).get("error") or {}
    except (ValueError, AttributeError):
        return ""
    details = [d.get("Message") for d in error.get("@Message.ExtendedInfo") or [] if isinstance(d, dict) and d.get("Message")]
    return " ".join(details)[:300] or str(error.get("message") or "")[:300]


def _first(session, path):
    """Adresse des ersten Eintrags einer Sammlung (ein BMC hat ein System, ein Gehäuse, sich selbst)."""
    members = session.get(path).get("Members") or []
    if not members:
        raise RedfishError("Der BMC nennt unter {} nichts.".format(path))
    return members[0]["@odata.id"]


def paths(session):
    key = (session.host, session.port)
    if key not in _paths:
        _paths[key] = {"system": _first(session, "/redfish/v1/Systems"), "chassis": _first(session, "/redfish/v1/Chassis"),
                       "manager": _first(session, "/redfish/v1/Managers")}
    return _paths[key]


# --------------------------------------------------------------------------- #
# Leser
# --------------------------------------------------------------------------- #

LIMITS = (("lnr", "LowerThresholdFatal"), ("lcr", "LowerThresholdCritical"), ("lnc", "LowerThresholdNonCritical"),
          ("unc", "UpperThresholdNonCritical"), ("ucr", "UpperThresholdCritical"), ("unr", "UpperThresholdFatal"))


def _sensor(item, kind, unit, reading):
    """Ein Eintrag aus Thermal oder Power -> Sensor in der Form von ``ipmi.parse_sensors``."""
    status = item.get("Status") or {}
    value = item.get(reading)
    if status.get("State") in GONE or not isinstance(value, (int, float)):
        return {"name": item.get("Name") or "?", "kind": "other", "value": None, "unit": "", "raw": "", "status": "na", "limits": {}}
    limits = {key: float(item[name]) for key, name in LIMITS if isinstance(item.get(name), (int, float))}
    return {"name": item.get("Name") or "?", "kind": kind, "value": float(value), "unit": unit, "raw": "",
            "status": HEALTH.get(status.get("Health"), "ok"), "limits": limits}


def parse_thermal(body):
    """Seite ``Thermal`` eines Gehäuses -> Sensoren für Temperaturen und Lüfter."""
    sensors = [_sensor(item, "temperature", "degrees C", "ReadingCelsius") for item in body.get("Temperatures") or []]
    sensors += [_sensor(item, "fan", "RPM", "Reading") for item in body.get("Fans") or []]
    return sensors


def parse_power(body):
    """Seite ``Power`` eines Gehäuses -> (Sensoren für Spannungen und Netzteile, Watt oder None, Grund).

    Ein Netzteil wird zu einem Sensor der Art ``supply``; sein Text nennt, was das Gerät dazu sagt.
    """
    sensors = [_sensor(item, "voltage", "Volts", "ReadingVolts") for item in body.get("Voltages") or []]
    for supply in body.get("PowerSupplies") or []:
        status = supply.get("Status") or {}
        parts = [status.get("State") or ""]
        parts += ["{} V".format(supply["LineInputVoltage"])] if isinstance(supply.get("LineInputVoltage"), (int, float)) else []
        parts += ["{} W".format(supply["PowerInputWatts"])] if isinstance(supply.get("PowerInputWatts"), (int, float)) else []
        parts += [supply["Model"]] if supply.get("Model") else []
        gone = status.get("State") in GONE
        sensors.append({"name": supply.get("Name") or "?", "kind": "supply", "value": None, "unit": "", "raw": "",
                        "text": ", ".join(p for p in parts if p), "limits": {},
                        "status": "na" if gone else HEALTH.get(status.get("Health"), "ok")})
    watts = next((c.get("PowerConsumedWatts") for c in body.get("PowerControl") or []), None)
    if isinstance(watts, (int, float)) and watts > 0:
        return sensors, int(round(watts)), ""
    return sensors, None, "PowerConsumedWatts: {}".format("null" if watts is None else watts)


def parse_events(body):
    """Einträge eines Ereignisprotokolls -> Ereignisse in der Form von ``ipmi.parse_events``. Die Zeit bleibt die
    Uhr des BMC, so wie er sie nennt."""
    events = []
    for entry in body.get("Members") or []:
        created = str(entry.get("Created") or "")
        events.append({"record": str(entry.get("Id") or ""), "at": created[:19].replace("T", " ") if len(created) >= 19 else "",
                       "sensor": entry.get("OemSensorType") or entry.get("SensorType") or "",
                       "event": entry.get("Message") or "",
                       "direction": {"Assert": "Asserted", "Deassert": "Deasserted"}.get(entry.get("EntryCode"), entry.get("EntryCode") or "")})
    return events


def parse_inventory(system, chassis, manager):
    """Angaben zur Hardware in der Form von ``ipmi.inventory``, dazu Prozessor, Arbeitsspeicher und BIOS."""
    processors, memory = system.get("ProcessorSummary") or {}, system.get("MemorySummary") or {}
    extra = {}
    if processors.get("Count"):
        extra["Processors"] = "{} × {}".format(processors["Count"], processors.get("Model") or "?")
    if memory.get("TotalSystemMemoryGiB"):
        extra["Memory"] = "{} GiB".format(memory["TotalSystemMemoryGiB"])
    if system.get("BiosVersion"):
        extra["BIOS"] = system["BiosVersion"]
    fru = {"Product Manufacturer": system.get("Manufacturer"), "Product Part Number": system.get("Model"),
           "Product Serial": system.get("SerialNumber"), "Board Product": chassis.get("Model"),
           "Chassis Part Number": chassis.get("PartNumber"), "Chassis Serial": chassis.get("SerialNumber")}
    bmc = {"Manufacturer Name": manager.get("Manufacturer") or chassis.get("Manufacturer"),
           "Firmware Revision": manager.get("FirmwareVersion"), "Redfish": "ja"}
    return {"fru": {k: str(v) for k, v in fru.items() if v}, "bmc": {k: str(v) for k, v in bmc.items() if v}, "system": extra}


def health(sensors, system, chassis):
    """Zustand: zuerst nach den Sensoren (wie bei IPMI), dazu das Urteil des BMC über System und Gehäuse – er sieht
    mehr als die Sensoren, etwa ein geöffnetes Gehäuse."""
    level, causes = ipmi.health(sensors, {})
    order = {"ok": 0, "warning": 1, "critical": 2}
    for name, part in (("System", system), ("Chassis", chassis)):
        status = part.get("Status") or {}
        verdict = {"Warning": "warning", "Critical": "critical"}.get(status.get("HealthRollup") or status.get("Health"), "ok")
        if order[verdict] > order[level] or (verdict != "ok" and not causes):
            level = verdict if order[verdict] > order[level] else level
            intrusion = (chassis.get("PhysicalSecurity") or {}).get("IntrusionSensor")
            cause = "Chassis Intrusion: {}".format(intrusion) if intrusion and intrusion != "Normal" else \
                "{}: {}".format(name, status.get("HealthRollup") or status.get("Health"))
            if cause not in causes:
                causes.append(cause)
    return level, causes


# --------------------------------------------------------------------------- #
# Eingriffe
# --------------------------------------------------------------------------- #

# Art zu schalten -> wie sie bei Redfish heisst (der erste Name, den der BMC anbietet, gilt)
RESET = {"on": ("On", "ForceOn"), "soft": ("GracefulShutdown",), "off": ("ForceOff",), "reset": ("ForceRestart",),
         "cycle": ("PowerCycle",)}
TARGETS = {"none": "None", "disk": "Hdd", "pxe": "Pxe", "cdrom": "Cd", "bios": "BiosSetup"}


# Die Namen, die die Norm für das Schalten kennt – um zusammengeklebte wieder zu trennen
KNOWN = ("On", "ForceOff", "GracefulShutdown", "GracefulRestart", "ForceRestart", "Nmi", "ForceOn", "PushPowerButton",
         "PowerCycle", "Suspend", "Pause", "Resume")


def _split(value):
    """Zerlegt einen Wert, der aus mehreren bekannten Namen besteht, in diese – sonst None."""
    if not value:
        return []
    for name in KNOWN:
        if value.startswith(name):
            rest = _split(value[len(name):])
            if rest is not None:
                return [name] + rest
    return None


def _reset(system):
    return (system.get("Actions") or {}).get("#ComputerSystem.Reset") or {}


def reset_name(system, action):
    """Der Name, unter dem der BMC diese Art zu schalten anbietet – oder None.

    Manche Firmware nennt zwei Namen ohne Trennung («GracefulShutdownGracefulRestart»); gemeint sind beide.
    """
    offered = _reset(system).get("ResetType@Redfish.AllowableValues") or []
    meant = set()
    for value in offered:
        meant |= set(_split(value) or [value])
    return next((name for name in RESET.get(action, ()) if name in meant), None)


def abilities(system, chassis):
    """Was sich an diesem BMC über Redfish tun lässt: {"power": [Arten], "rearm": Gehäusekontakt zurücksetzbar}."""
    intrusion = (chassis.get("PhysicalSecurity") or {}).get("IntrusionSensor")
    return {"power": [a for a in ipmi.POWER if reset_name(system, a)] if _reset(system).get("target") else [],
            "rearm": bool(intrusion and intrusion != "Normal")}


def power(access, secret, action):
    with Session(access, secret) as session:
        system = session.get(paths(session)["system"])
        name = reset_name(system, action)
        if not name:
            raise RedfishError("Der BMC bietet diese Art zu schalten nicht an.")
        session.send("POST", _reset(system)["target"], {"ResetType": name})
        return name


def bootdev(access, secret, device, uefi=True):
    if device not in TARGETS:
        raise RedfishError("Dieses Startgerät gibt es nicht.")
    boot = {"BootSourceOverrideEnabled": "Disabled", "BootSourceOverrideTarget": "None"} if device == "none" else \
        {"BootSourceOverrideEnabled": "Once", "BootSourceOverrideTarget": TARGETS[device],
         "BootSourceOverrideMode": "UEFI" if uefi else "Legacy"}
    with Session(access, secret) as session:
        session.send("PATCH", paths(session)["system"], {"Boot": boot})
        return boot["BootSourceOverrideTarget"]


def identify(access, secret, on):
    with Session(access, secret) as session:
        where = paths(session)["system"]
        newer = "LocationIndicatorActive" in session.get(where)
        session.send("PATCH", where, {"LocationIndicatorActive": bool(on)} if newer else {"IndicatorLED": "Blinking" if on else "Off"})
        return "on" if on else "off"


def rearm(access, secret):
    """Setzt den Gehäusekontakt zurück, nachdem das Gehäuse wieder geschlossen ist."""
    with Session(access, secret) as session:
        session.send("PATCH", paths(session)["chassis"], {"PhysicalSecurity": {"IntrusionSensor": "Normal"}})
        return "Normal"


FAN_NAMES = {"standard": "Standard", "full": "FullSpeed", "optimal": "Optimal", "heavyio": "HeavyIO"}
FAN_PATH = "/Oem/Supermicro/FanMode"            # Eigenheit von Supermicro, unterhalb des BMC
RAKP_PATH = "/Oem/Supermicro/SMCRAKP"


IKVM_PATH = "/Oem/Supermicro/IKVM"
# Die Adresse, unter der ein Supermicro-BMC seine grafische Konsole öffnet: eine Stelle auf ihm selbst, nie eine
# Adresse mit eigenem Rechnernamen – dorthin wird ein Browser geschickt.
IKVM_URI = re.compile(r"/[A-Za-z0-9_\-]+(?:/[A-Za-z0-9_\-]+)*\.IKVM")


def console_link(access, secret):
    """Die grafische Konsole des BMC im Browser (Eigenheit von Supermicro): (Adresse, Fingerabdruck des Zertifikats).

    Der BMC gibt über Redfish eine Stelle heraus, die einen Schlüssel für genau diese eine Sitzung trägt; wer sie
    aufruft, steht ohne Anmeldung in der Konsole. Wirft ``RedfishError`` – mit ``cause`` 'absent', wenn der BMC keine
    solche Konsole anbietet.
    """
    with Session(access, secret) as session:
        found = _optional(session, paths(session)["manager"] + IKVM_PATH)
        uri = found.get("URI")
        if not isinstance(uri, str) or not uri:
            raise RedfishError("Der BMC bietet über Redfish keine grafische Konsole an.", "absent")
        if not IKVM_URI.fullmatch(uri):
            raise RedfishError("Der BMC nennt für seine Konsole eine Adresse, die Maschinist nicht erwartet.")
        host = "[{}]".format(session.host) if ":" in session.host else session.host
        port = "" if session.port == 443 else ":{}".format(session.port)
        return "https://{}{}{}".format(host, port, uri), session.fingerprint


def _optional(session, path):
    """Eine Seite, die es nicht bei jedem BMC gibt: ihr Inhalt oder {}."""
    try:
        return session.get(path)
    except RedfishError as exc:
        if exc.cause:               # abgelehnt oder anderes Zertifikat: Das ist kein «gibt es nicht»
            raise
        return {}


def settings(session, where, manager):
    """Was sich am BMC einstellen lässt und wie es steht: Lüfter-Betriebsart, Netzwerk, «SMC RAKP»."""
    found = {}
    fan = _optional(session, where["manager"] + FAN_PATH)
    if fan.get("Mode"):
        offered = fan.get("Mode@Redfish.AllowableValues") or list(FAN_NAMES.values())
        found["fan_mode"] = next((k for k, v in FAN_NAMES.items() if v == fan["Mode"]), None)
        found["fan_modes"] = [k for k, v in FAN_NAMES.items() if v in offered]
    link = (manager.get("EthernetInterfaces") or {}).get("@odata.id")
    members = (_optional(session, link).get("Members") or []) if link else []
    port = _optional(session, members[0]["@odata.id"]) if members else {}
    if port:
        address = next(iter(port.get("IPv4Addresses") or []), {})
        vlan = port.get("VLAN") or {}
        net = {"source": address.get("AddressOrigin") or "", "address": address.get("Address") or "", "mask": address.get("SubnetMask") or "",
               "gateway": address.get("Gateway") or "", "mac": port.get("MACAddress") or "", "hostname": port.get("HostName") or "",
               "vlan": str(vlan.get("VLANId")) if vlan.get("VLANEnable") else ""}
        found["network"] = {k: v for k, v in net.items() if v}
    rakp = _optional(session, where["manager"] + RAKP_PATH)
    if rakp.get("Mode"):
        found["smc_rakp"] = rakp["Mode"]
    return found


def set_fan_mode(access, secret, mode):
    if mode not in FAN_NAMES:
        raise RedfishError("Diese Betriebsart gibt es nicht.")
    with Session(access, secret) as session:
        session.send("PATCH", paths(session)["manager"] + FAN_PATH, {"Mode": FAN_NAMES[mode]})
        return FAN_NAMES[mode]


def clear_events(access, secret):
    """Leert das Ereignisprotokoll des Geräts. Das lässt sich nicht zurücknehmen."""
    with Session(access, secret) as session:
        system = session.get(paths(session)["system"])
        services = session.get((system.get("LogServices") or {}).get("@odata.id") or paths(session)["system"] + "/LogServices")
        members = services.get("Members") or []
        target = ((session.get(members[0]["@odata.id"]).get("Actions") or {}).get("#LogService.ClearLog") or {}).get("target") if members else None
        if not target:
            raise RedfishError("Der BMC bietet das Leeren des Ereignisprotokolls nicht an.")
        session.send("POST", target, {})
        return "ClearLog"


# --------------------------------------------------------------------------- #
# Abfrage
# --------------------------------------------------------------------------- #

def read(access, secret, want_events=False, want_inventory=False):
    """Eine Runde: liest den BMC und gibt den Stand zurück – in der Form, die ``bmc.poll`` festhält.

    ``events`` und ``inventory`` sind None, wenn sie nicht verlangt waren. ``pin`` ist der Fingerabdruck des
    Zertifikats, das der BMC gezeigt hat.
    """
    with Session(access, secret) as session:
        try:
            where = paths(session)
            system, chassis = session.get(where["system"]), session.get(where["chassis"])
        except RedfishError:
            _paths.pop((session.host, session.port), None)       # beim nächsten Mal neu nachsehen
            raise
        sensors = parse_thermal(session.get(where["chassis"] + "/Thermal"))
        more, watts, watts_note = parse_power(session.get(where["chassis"] + "/Power"))
        sensors += more
        events = inventory = None
        if want_events:
            events, link = [], ((system.get("LogServices") or {}).get("@odata.id") or where["system"] + "/LogServices")
            services = session.get(link).get("Members") or []
            page = services[0]["@odata.id"] + "/Entries" if services else None
            for _ in range(PAGES):
                if not page:
                    break
                body = session.get(page)
                events += parse_events(body)
                page = body.get("Members@odata.nextLink")
        if want_inventory:
            manager = session.get(where["manager"])
            inventory = parse_inventory(system, chassis, manager)
            inventory["settings"] = settings(session, where, manager)
        level, causes = health(sensors, system, chassis)
        intrusion = (chassis.get("PhysicalSecurity") or {}).get("IntrusionSensor")
        pairs = {"System Power": str(system.get("PowerState") or "").lower(),
                 "System Health": (system.get("Status") or {}).get("Health") or "",
                 "Chassis Health": (chassis.get("Status") or {}).get("HealthRollup") or (chassis.get("Status") or {}).get("Health") or "",
                 "Chassis Intrusion": intrusion or "", "Indicator LED": system.get("IndicatorLED") or ""}
        boot = system.get("Boot") or {}
        once = boot.get("BootSourceOverrideEnabled") not in (None, "Disabled")
        return {"can": abilities(system, chassis),
                "boot": next((k for k, v in TARGETS.items() if v == boot.get("BootSourceOverrideTarget")), "none") if once else "none",
                "led": bool(system.get("LocationIndicatorActive") or system.get("IndicatorLED") in ("Blinking", "Lit")),
                "power": pairs["System Power"], "chassis": {k: v for k, v in pairs.items() if v}, "sensors": sensors,
                "watts": watts, "watts_note": watts_note, "level": level, "causes": causes, "events": events,
                "inventory": inventory, "pin": session.fingerprint}
