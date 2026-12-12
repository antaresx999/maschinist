"""IPMI 2.0 über das Programm ``ipmitool``: aufrufen und dessen Ausgaben lesen.

Maschinist spricht nicht selbst IPMI, sondern ruft ipmitool auf – das Programm, mit dem auch die Hersteller ihre
Geräte beschreiben. So lässt sich jeder Aufruf auf der Befehlszeile nachstellen, wenn ein Gerät anders antwortet
als erwartet. Das Passwort geht über die Umgebung an ipmitool (``IPMI_PASSWORD``), nie über die Befehlszeile: Dort
wäre es für andere Benutzer des Rechners sichtbar.

Die Leser unten sind nachsichtig: Zeilen, die sie nicht verstehen, lassen sie aus. Je nach Hersteller und Fassung
weichen die Ausgaben leicht voneinander ab.
"""
import os
import re
import shutil
import subprocess

from . import config

# Zeilen der ausführlichen Ausgabe (-v), die nichts über einen Fehler sagen
NOISE = ("Loading IANA", "Using best available", "Running Get", "Discovered IPMB", "Invalid completion code")
PRIVILEGES = ("USER", "OPERATOR", "ADMINISTRATOR")      # Rolle des Benutzers am BMC, für die die Sitzung angemeldet wird
DEFAULT_PRIVILEGE = "OPERATOR"
TIMEOUT = 90


class IpmiError(RuntimeError):
    """ipmitool ist gescheitert; der Text nennt den Grund in den Worten von ipmitool. ``cause`` ist der Schlüssel der
    Ursache, wenn keine Sitzung zustande kam und ipmitool den Grund genannt hat (siehe ``CAUSES``)."""
    cause = ""


def binary():
    return config.IPMITOOL_BIN or shutil.which("ipmitool") or ""


def version():
    if not binary():
        return ""
    try:
        out = subprocess.run([binary(), "-V"], capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
        return (out.stdout or out.stderr).strip().splitlines()[0] if out.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError, IndexError):
        return ""


def reason(text, lines=2, limit=300):
    """Die letzten sprechenden Zeilen einer Fehlerausgabe."""
    useful = [line.strip().lstrip("> ") for line in (text or "").splitlines() if line.strip() and not line.startswith(NOISE)]
    return " ".join(useful[-lines:])[-limit:]


def command_line(access, args):
    """Der Aufruf als Liste – ohne Passwort; es steht in der Umgebung."""
    privilege = (access.get("options") or {}).get("privilege") or DEFAULT_PRIVILEGE
    return [binary(), "-I", "lanplus", "-H", access["address"], "-p", str(access.get("port") or 623),
            "-U", access["username"], "-E", "-L", privilege if privilege in PRIVILEGES else DEFAULT_PRIVILEGE,
            "-N", "3", "-R", "2"] + list(args)


def _env(secret):
    """Umgebung für ipmitool: das Passwort und sonst nur das Nötigste."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "IPMI_PASSWORD": secret}
    env.update({k: v for k, v in os.environ.items() if k.startswith("FAKE_IPMI_")})      # Stellschrauben der Tests
    return env


def run(access, secret, args, timeout=TIMEOUT):
    """Ruft ipmitool gegen den BMC auf und gibt die Ausgabe zurück. Wirft IpmiError."""
    if not binary():
        raise IpmiError("Das Programm «ipmitool» ist nicht installiert.")
    try:
        out = subprocess.run(command_line(access, args), env=_env(secret), capture_output=True, text=True, timeout=timeout,
                             stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise IpmiError("ipmitool ist nach {} Sekunden nicht fertig geworden.".format(timeout))
    except OSError as exc:
        raise IpmiError(str(exc))
    if out.returncode != 0:
        error = IpmiError(reason(out.stderr) or reason(out.stdout) or "ipmitool meldet Fehler {}.".format(out.returncode))
        error.cause = cause_of(out.stderr) if NO_SESSION in out.stderr else ""
        raise error
    return out.stdout


# Woran eine Sitzung scheitert: Schlüssel der Ursache -> woran sie in der ausführlichen Ausgabe zu erkennen ist
CAUSES = (
    ("password", re.compile(r"RAKP 2 HMAC is invalid", re.I)),
    ("user", re.compile(r"unauthorized name", re.I)),
    ("privilege", re.compile(r"privilege", re.I)),
    ("cipher", re.compile(r"no matching cipher suite|unsupported cipher suite", re.I)),
)
NO_SESSION = "Unable to establish"      # so meldet ipmitool, dass keine Sitzung zustande kam


def cause_of(text):
    """Schlüssel der Ursache aus der Fehlerausgabe von ipmitool – oder '' (unbekannt)."""
    return next((key for key, pattern in CAUSES if pattern.search(text or "")), "")


# --------------------------------------------------------------------------- #
# Leser
# --------------------------------------------------------------------------- #

KINDS = {"degrees C": "temperature", "RPM": "fan", "Volts": "voltage", "Amps": "current", "Watts": "power"}
LEVELS = ("lnr", "lcr", "lnc", "unc", "ucr", "unr")      # die sechs Grenzwerte, von «unten nicht behebbar» bis «oben nicht behebbar»


def _number(text):
    try:
        return float(text)
    except (TypeError, ValueError):
        return None


def parse_sensors(text):
    """Ausgabe von ``ipmitool sensor`` -> Liste von Sensoren.

    Je Zeile: Name | Wert | Einheit | Zustand | sechs Grenzwerte. Ein Sensor mit Messwert hat ``kind`` temperature,
    fan, voltage, current, power oder other; ein Sensor mit Zuständen statt Messwert hat ``kind`` discrete und den
    rohen Wert in ``raw``. ``status``: ok, nc (Warnung), cr (kritisch), nr (nicht behebbar) oder na (kein Wert).
    """
    sensors = []
    for line in text.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 4 or not parts[0]:
            continue
        name, value, unit, status = parts[:4]
        if unit == "discrete":
            sensors.append({"name": name, "kind": "discrete", "value": None, "unit": "", "raw": "" if value == "na" else value,
                            "status": "na" if value == "na" else "", "limits": {}})
            continue
        number = _number(value)
        status = status.lower() if status.lower() in ("ok", "nc", "cr", "nr") and number is not None else "na"
        limits = {key: _number(part) for key, part in zip(LEVELS, parts[4:10])}
        sensors.append({"name": name, "kind": KINDS.get(unit, "other"), "value": number, "unit": unit if number is not None else "",
                        "raw": "", "status": status, "limits": {k: v for k, v in limits.items() if v is not None}})
    return sensors


def parse_pairs(text):
    """Zeilen der Form «Name : Wert» -> dict. Bei Wiederholungen gilt der erste Wert."""
    found = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        key, value = " ".join(key.split()), value.strip()
        if sep and key and key not in found:
            found[key] = value
    return found


def parse_power(text):
    """Ausgabe von ``ipmitool dcmi power reading`` -> Watt oder None.

    Ein Gerät ohne Messung im Netzteil antwortet trotzdem – mit 0 Watt und dem Vermerk «deactivated». Das ist kein
    Messwert: Dann gilt None.
    """
    match = re.search(r"Instantaneous power reading:\s*(\d+)\s*Watts", text)
    if not match or re.search(r"Power reading state is:\s*deactivated", text):
        return None
    return int(match.group(1))


def parse_events(text):
    """Ausgabe von ``ipmitool sel elist`` -> Liste von Ereignissen, in der Reihenfolge des Geräts.

    Je Zeile: Nummer | Datum | Zeit | Sensor | Ereignis | Richtung. Das Datum steht als MM/TT/JJJJ da, bei
    ipmitool 1.8.19 als MM/TT/JJ; hinter der Zeit kann die Zeitzone stehen. Die Zeit ist die Uhr des BMC. Steht
    dessen Uhr nicht («Pre-Init»), bleibt ``at`` leer.
    """
    events = []
    for line in text.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 5 or not re.fullmatch(r"[0-9a-fA-F]+", parts[0]):
            continue
        date = re.fullmatch(r"(\d{2})/(\d{2})/(\d{4}|\d{2})", parts[1])
        clock = re.match(r"(\d{2}:\d{2}:\d{2})", parts[2])
        year = date.group(3) if date and len(date.group(3)) == 4 else "20" + date.group(3) if date else ""
        at = "{}-{}-{} {}".format(year, date.group(1), date.group(2), clock.group(1)) if date and clock else ""
        events.append({"record": parts[0].lower(), "at": at, "sensor": parts[3], "event": parts[4],
                       "direction": parts[5] if len(parts) > 5 else ""})
    return events


def parse_states(text):
    """Ausgabe von ``ipmitool sdr elist`` -> {Name: {"entity", "state", "text"}}.

    Je Zeile: Name | Nummer | Zustand | Baugruppe | Text. Die Baugruppe («10.1») sagt, wozu der Sensor gehört: 10 ist
    ein Netzteil. Der Text nennt bei Sensoren ohne Messwert den Zustand in Worten, etwa «Presence detected».
    """
    found = {}
    for line in text.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) >= 5 and parts[0]:
            found[parts[0]] = {"entity": parts[3], "state": parts[2].lower(), "text": parts[4]}
    return found


# --------------------------------------------------------------------------- #
# Abfragen
# --------------------------------------------------------------------------- #

def chassis(access, secret):
    """Stromzustand und Gehäuse. Das ist die erste Abfrage jeder Runde; sie läuft ausführlich (-v), weil ipmitool nur
    so sagt, woran eine Sitzung scheitert. Ein zweiter Versuch zum Nachfragen wäre ein zweiter Fehlversuch am BMC –
    und der sperrt ein Konto nach wenigen davon. Mehr als -v darf es nie sein: Ab -vv gibt ipmitool Schlüssel aus."""
    return parse_pairs(run(access, secret, ["-v", "chassis", "status"]))


def sensors(access, secret):
    return parse_sensors(run(access, secret, ["sensor"]))


# Wörter, an denen ein ausgefallenes oder gefährdetes Netzteil im Text seines Zustands zu erkennen ist
SUPPLY_BAD = ("failure detected", "ac lost", "input lost", "out-of-range", "config error")
SUPPLY_WARN = ("predictive",)


SUPPLY_ENTITY = "10."       # Baugruppe «Netzteil» nach der IPMI-Norm


def states(access, secret):
    """Zustände der Sensoren in Worten (siehe ``parse_states``). Leer, wenn das Gerät dazu nichts sagt."""
    try:
        return parse_states(run(access, secret, ["sdr", "elist"]))
    except IpmiError:
        return {}


def with_states(sensor_list, found):
    """Trägt bei Sensoren ohne Messwert den Zustand in Worten ein. Sensoren der Baugruppe «Netzteil» werden zu
    ``kind`` supply, und ihr Zustand folgt dem Text: ausgefallen ist kritisch."""
    for sensor in sensor_list:
        state = found.get(sensor["name"])
        if state is None or sensor["kind"] != "discrete":
            continue
        text = "" if state["text"].lower() == "no reading" else state["text"]
        sensor["text"] = text
        if state["state"] == "ns":
            sensor["status"] = "na"
        if state["entity"].startswith(SUPPLY_ENTITY):
            low = text.lower()
            sensor["kind"] = "supply"
            sensor["status"] = "cr" if any(w in low for w in SUPPLY_BAD) else "nc" if any(w in low for w in SUPPLY_WARN) else \
                "ok" if text else "na"
    return sensor_list


def power_watts(access, secret):
    """Stromaufnahme: (Watt, '') – oder (None, Grund), wenn das Gerät sie nicht nennt. Nicht jede Platine kann das,
    und manche nennt sie nur einem Benutzer mit höherer Rolle."""
    try:
        out = run(access, secret, ["dcmi", "power", "reading"])
        watts = parse_power(out)
        if watts is not None:
            return watts, ""
        state = re.search(r"Power reading state is:\s*(\S+)", out)
        return None, "Power reading state is: {}".format(state.group(1)) if state else "keine Angabe"
    except IpmiError as exc:
        return None, str(exc)


def events(access, secret):
    return parse_events(run(access, secret, ["sel", "elist"]))


def inventory(access, secret):
    """Angaben zum BMC und zur Hardware (Typ, Seriennummern). Fehlt ein Teil, bleibt er leer."""
    found = {"bmc": parse_pairs(run(access, secret, ["mc", "info"])), "fru": {}}
    try:
        found["fru"] = parse_pairs(run(access, secret, ["fru", "print", "0"]))
    except IpmiError:
        pass
    found["settings"] = settings(access, secret, found["bmc"])
    return found


# --------------------------------------------------------------------------- #
# Eingriffe
# --------------------------------------------------------------------------- #

POWER = ("on", "soft", "off", "reset", "cycle")       # ein, sanft herunterfahren, hart aus, Reset, aus und wieder ein
BOOT = ("none", "disk", "pxe", "cdrom", "bios")        # Startgerät für den nächsten Start


def power(access, secret, action):
    """Schaltet den Server. Gibt zurück, was ipmitool dazu sagt."""
    if action not in POWER:
        raise IpmiError("Diese Art zu schalten gibt es nicht.")
    return run(access, secret, ["chassis", "power", action]).strip()


def bootdev(access, secret, device, uefi=True):
    """Legt fest, wovon der Server beim nächsten Start startet ('none' nimmt die Vorgabe zurück)."""
    if device not in BOOT:
        raise IpmiError("Dieses Startgerät gibt es nicht.")
    args = ["chassis", "bootdev", device] + (["options=efiboot"] if uefi and device != "none" else [])
    return run(access, secret, args).strip()


def identify(access, secret, on):
    """Schaltet die Lampe zum Auffinden des Servers ein (für vier Minuten, länger kennt IPMI einheitlich nicht) oder aus.
    Ob sie leuchtet oder blinkt, legt der Hersteller fest."""
    return run(access, secret, ["chassis", "identify", "240" if on else "0"]).strip()


# --------------------------------------------------------------------------- #
# Einstellungen des BMC
# --------------------------------------------------------------------------- #

POLICIES = ("always-on", "previous", "always-off")     # nach einem Stromausfall: einschalten, wie vorher, aus bleiben
FAN_MODES = ("standard", "full", "optimal", "heavyio")  # Betriebsarten der Lüfter bei Supermicro
_FAN_CODES = {"standard": 0, "full": 1, "optimal": 2, "heavyio": 4}
SUPERMICRO = "10876"                                    # Kennzahl des Herstellers in «mc info»


def is_supermicro(bmc_info):
    return str((bmc_info or {}).get("Manufacturer ID") or "").startswith(SUPERMICRO)


def set_policy(access, secret, policy):
    """Legt fest, was der Server tut, wenn der Strom nach einem Ausfall wiederkommt."""
    if policy not in POLICIES:
        raise IpmiError("Dieses Verhalten gibt es nicht.")
    return run(access, secret, ["chassis", "policy", policy]).strip()


def fan_mode(access, secret):
    """Betriebsart der Lüfter (Eigenheit von Supermicro) – oder None, wenn das Gerät den Befehl nicht kennt."""
    try:
        code = int(run(access, secret, ["raw", "0x30", "0x45", "0x00"]).strip().split()[0], 16)
    except (IpmiError, ValueError, IndexError):
        return None
    return next((name for name, value in _FAN_CODES.items() if value == code), None)


def set_fan_mode(access, secret, mode):
    if mode not in _FAN_CODES:
        raise IpmiError("Diese Betriebsart gibt es nicht.")
    run(access, secret, ["raw", "0x30", "0x45", "0x01", "0x{:02x}".format(_FAN_CODES[mode])])
    return mode


def clear_events(access, secret):
    """Leert das Ereignisprotokoll des Geräts. Das lässt sich nicht zurücknehmen."""
    return run(access, secret, ["sel", "clear"]).strip()


def network(access, secret):
    """Netzwerk des BMC, wie er es selbst nennt: Adresse, Maske, Gateway, Herkunft, MAC, VLAN. Leer, wenn er nichts sagt."""
    try:
        pairs = parse_pairs(run(access, secret, ["lan", "print", "1"]))
    except IpmiError:
        return {}
    vlan = pairs.get("802.1q VLAN ID", "")
    found = {"source": pairs.get("IP Address Source", "").replace(" Address", ""), "address": pairs.get("IP Address", ""),
             "mask": pairs.get("Subnet Mask", ""), "gateway": pairs.get("Default Gateway IP", ""), "mac": pairs.get("MAC Address", ""),
             "vlan": "" if vlan.lower() in ("", "disabled") else vlan}
    return {k: v for k, v in found.items() if v}


def settings(access, secret, bmc_info):
    """Was sich am BMC einstellen lässt und wie es steht (das Verhalten nach Stromausfall steht beim Gehäuse)."""
    found = {"network": network(access, secret), "policies": list(POLICIES)}
    if is_supermicro(bmc_info):
        found["fan_mode"], found["fan_modes"] = fan_mode(access, secret), list(FAN_MODES)
    return found


FAULTS = ("Main Power Fault", "Power Control Fault", "Power Overload", "Drive Fault", "Cooling/Fan Fault")


def health(sensor_list, chassis_state):
    """Zustand aus Sensoren und Gehäuse: ('ok' | 'warning' | 'critical', [Namen der Ursachen])."""
    critical = [s["name"] for s in sensor_list if s["status"] in ("cr", "nr")]
    critical += [name for name in FAULTS if chassis_state.get(name, "").lower() == "true"]
    warning = [s["name"] for s in sensor_list if s["status"] == "nc"]
    if critical:
        return "critical", critical + warning
    return ("warning", warning) if warning else ("ok", [])
