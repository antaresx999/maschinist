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

PRIVILEGES = ("USER", "OPERATOR", "ADMINISTRATOR")      # Rolle des Benutzers am BMC, für die die Sitzung angemeldet wird
DEFAULT_PRIVILEGE = "OPERATOR"
TIMEOUT = 90


class IpmiError(RuntimeError):
    """ipmitool ist gescheitert; der Text nennt den Grund in den Worten von ipmitool."""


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
    useful = [line.strip() for line in (text or "").splitlines() if line.strip()]
    return " ".join(useful[-lines:])[-limit:]


def command_line(access, args):
    """Der Aufruf als Liste – ohne Passwort; es steht in der Umgebung."""
    privilege = (access.get("options") or {}).get("privilege") or DEFAULT_PRIVILEGE
    return [binary(), "-I", "lanplus", "-H", access["address"], "-p", str(access.get("port") or 623),
            "-U", access["username"], "-E", "-L", privilege if privilege in PRIVILEGES else DEFAULT_PRIVILEGE,
            "-N", "3", "-R", "2"] + list(args)


def run(access, secret, args, timeout=TIMEOUT):
    """Ruft ipmitool gegen den BMC auf und gibt die Ausgabe zurück. Wirft IpmiError."""
    if not binary():
        raise IpmiError("Das Programm «ipmitool» ist nicht installiert.")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "IPMI_PASSWORD": secret}
    env.update({k: v for k, v in os.environ.items() if k.startswith("FAKE_IPMI_")})      # Stellschrauben der Tests
    try:
        out = subprocess.run(command_line(access, args), env=env, capture_output=True, text=True, timeout=timeout,
                             stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise IpmiError("ipmitool ist nach {} Sekunden nicht fertig geworden.".format(timeout))
    except OSError as exc:
        raise IpmiError(str(exc))
    if out.returncode != 0:
        raise IpmiError(reason(out.stderr) or reason(out.stdout) or "ipmitool meldet Fehler {}.".format(out.returncode))
    return out.stdout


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
    """Ausgabe von ``ipmitool dcmi power reading`` -> Watt oder None."""
    match = re.search(r"Instantaneous power reading:\s*(\d+)\s*Watts", text)
    return int(match.group(1)) if match else None


def parse_events(text):
    """Ausgabe von ``ipmitool sel elist`` -> Liste von Ereignissen, in der Reihenfolge des Geräts.

    Je Zeile: Nummer | Datum | Zeit | Sensor | Ereignis | Richtung. Das Datum steht als MM/TT/JJJJ da; die Zeit ist
    die Uhr des BMC. Steht dessen Uhr nicht («Pre-Init»), bleibt ``at`` leer.
    """
    events = []
    for line in text.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 5 or not re.fullmatch(r"[0-9a-fA-F]+", parts[0]):
            continue
        date = re.fullmatch(r"(\d{2})/(\d{2})/(\d{4})", parts[1])
        clock = re.match(r"(\d{2}:\d{2}:\d{2})", parts[2])
        at = "{}-{}-{} {}".format(date.group(3), date.group(1), date.group(2), clock.group(1)) if date and clock else ""
        events.append({"record": parts[0].lower(), "at": at, "sensor": parts[3], "event": parts[4],
                       "direction": parts[5] if len(parts) > 5 else ""})
    return events


def parse_states(text):
    """Ausgabe von ``ipmitool sdr type …`` -> {Name: Zustand in Worten}, etwa «Presence detected».

    Je Zeile: Name | Nummer | Zustand | Einheit im Gerät | Text.
    """
    found = {}
    for line in text.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) >= 5 and parts[0]:
            found[parts[0]] = parts[4]
    return found


# --------------------------------------------------------------------------- #
# Abfragen
# --------------------------------------------------------------------------- #

def chassis(access, secret):
    return parse_pairs(run(access, secret, ["chassis", "status"]))


def sensors(access, secret):
    return parse_sensors(run(access, secret, ["sensor"]))


# Wörter, an denen ein ausgefallenes oder gefährdetes Netzteil im Text seines Zustands zu erkennen ist
SUPPLY_BAD = ("failure detected", "ac lost", "input lost", "out-of-range", "config error")
SUPPLY_WARN = ("predictive",)


def supplies(access, secret):
    """Zustand der Netzteile in Worten: {Name: Text}. Leer, wenn das Gerät dazu nichts sagt."""
    try:
        return parse_states(run(access, secret, ["sdr", "type", "Power Supply"]))
    except IpmiError:
        return {}


def with_supplies(sensor_list, states):
    """Trägt bei den Netzteil-Sensoren den Zustand in Worten ein und leitet daraus ihren Zustand ab."""
    for sensor in sensor_list:
        text = states.get(sensor["name"])
        if text is None or sensor["kind"] != "discrete":
            continue
        low = text.lower()
        sensor["text"], sensor["kind"] = text, "supply"
        sensor["status"] = "cr" if any(w in low for w in SUPPLY_BAD) else "nc" if any(w in low for w in SUPPLY_WARN) else \
            "ok" if text else "na"
    return sensor_list


def power_watts(access, secret):
    """Stromaufnahme in Watt – oder None, wenn das Gerät sie nicht nennt (nicht jede Platine kann das)."""
    try:
        return parse_power(run(access, secret, ["dcmi", "power", "reading"]))
    except IpmiError:
        return None


def events(access, secret):
    return parse_events(run(access, secret, ["sel", "elist"]))


def inventory(access, secret):
    """Angaben zum BMC und zur Hardware (Typ, Seriennummern). Fehlt ein Teil, bleibt er leer."""
    found = {"bmc": parse_pairs(run(access, secret, ["mc", "info"])), "fru": {}}
    try:
        found["fru"] = parse_pairs(run(access, secret, ["fru", "print", "0"]))
    except IpmiError:
        pass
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
