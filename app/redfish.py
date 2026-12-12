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

    def get(self, path):
        """Liest eine Seite und gibt sie als dict zurück. Wirft RedfishError."""
        for attempt in (1, 2):
            if not self.conn:
                self._connect()
            try:
                self.conn.request("GET", path, headers=self.headers)
                response = self.conn.getresponse()
                body = response.read()
                break
            except (http.client.HTTPException, OSError, ssl.SSLError) as exc:
                self.close()                              # der BMC hat die Verbindung geschlossen: einmal neu aufbauen
                if attempt == 2:
                    raise RedfishError("Die Verbindung ist abgebrochen: {}".format(exc))
        if response.status == 401:
            raise RedfishError("Der BMC lehnt die Anmeldung ab (HTTP 401).", "password")
        if response.status == 403:
            raise RedfishError("Dem Benutzer fehlt am BMC das Recht dafür (HTTP 403).", "privilege")
        if response.status != 200:
            raise RedfishError("Der BMC antwortet auf {} mit HTTP {}.".format(path, response.status))
        try:
            data = json.loads(body.decode("utf-8"))
        except ValueError:
            raise RedfishError("Der BMC antwortet auf {} nicht mit JSON.".format(path))
        if not isinstance(data, dict):
            raise RedfishError("Der BMC antwortet auf {} mit etwas Unerwartetem.".format(path))
        return data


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
            inventory = parse_inventory(system, chassis, session.get(where["manager"]))
        level, causes = health(sensors, system, chassis)
        intrusion = (chassis.get("PhysicalSecurity") or {}).get("IntrusionSensor")
        pairs = {"System Power": str(system.get("PowerState") or "").lower(),
                 "System Health": (system.get("Status") or {}).get("Health") or "",
                 "Chassis Health": (chassis.get("Status") or {}).get("HealthRollup") or (chassis.get("Status") or {}).get("Health") or "",
                 "Chassis Intrusion": intrusion or "", "Indicator LED": system.get("IndicatorLED") or ""}
        return {"power": pairs["System Power"], "chassis": {k: v for k, v in pairs.items() if v}, "sensors": sensors,
                "watts": watts, "watts_note": watts_note, "level": level, "causes": causes, "events": events,
                "inventory": inventory, "pin": session.fingerprint}
