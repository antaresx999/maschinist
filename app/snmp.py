"""SNMP Version 3 über das Programm «snmpbulkwalk» (net-snmp).

Wie bei ipmitool und ssh ruft Maschinist das Programm auf, das auch ein Administrator benutzt: Jede Abfrage lässt sich
auf der Befehlszeile nachstellen. Gelesen wird nur – Maschinist schreibt über SNMP nichts.

- Nur Version 3: Der Benutzer meldet sich mit einem Passwort an, und die Daten gehen verschlüsselt über das Netz.
  Die älteren Versionen kennen nur ein Kennwort im Klartext («Community»).
- Benutzername und Passwörter stehen nie auf der Befehlszeile (dort sähe sie jeder Benutzer des Rechners): Sie
  stehen für die Dauer des Aufrufs in einer Datei, die nur der Dienst lesen darf (``SNMPCONFPATH``).
- Ohne MIB-Dateien: Maschinist fragt nach Nummern und bekommt Nummern. So ist die Ausgabe auf jedem Rechner dieselbe.
"""
import ipaddress
import os
import re
import shutil
import subprocess
import tempfile

from . import config

AUTH = ("SHA", "MD5")                   # wie sich der Benutzer ausweist
PRIV = ("AES", "DES", "none")           # wie die Daten verschlüsselt werden; «none»: gar nicht
USER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]{0,31}")
SECRET = re.compile(r"[\x20-\x7e]{8,64}")       # SNMP verlangt mindestens acht Zeichen
WAIT = 5                                # Sekunden, die das Programm auf eine Antwort wartet
RETRIES = 1
# Woran eine Abfrage scheitert, in den Worten des Programms -> Ursache (die Texte dazu: ``nas.cause_<ursache>``)
CAUSES = (
    ("auth", re.compile(r"Authentication failure", re.I)),
    ("user", re.compile(r"Unknown user name", re.I)),
    ("level", re.compile(r"Unsupported security level|Decryption error|authorization", re.I)),
    # Die Anmeldung wurde beantwortet, die Abfrage danach nicht: Meist stimmt das Passwort der Verschlüsselung nicht.
    ("privacy", re.compile(r"Timeout: No Response from", re.I)),
    ("silent", re.compile(r"Timeout|No route to host|Network is unreachable|Unknown host|Connection refused", re.I)),
)
NOISE = re.compile(r"No log handling enabled|Created directory:|^\s*$")
LINE = re.compile(r"(\.\d+(?:\.\d+)*) = (?:([A-Za-z][A-Za-z0-9-]*): ?)?(.*)", re.S)
OID = re.compile(r"\d+(\.\d+){2,40}")
NUMBERS = ("INTEGER", "Gauge32", "Counter32", "Counter64", "Timeticks", "Unsigned32", "UInteger32", "Integer32")


class SnmpError(RuntimeError):
    """Die Abfrage ist gescheitert; ``cause`` nennt die Ursache, wenn sie sich erkennen liess."""

    def __init__(self, text, cause=""):
        super().__init__(text)
        self.cause = cause


def binary():
    return config.SNMPWALK_BIN or shutil.which("snmpbulkwalk")


def target(address, port):
    """Adresse und Port, wie net-snmp sie erwartet – eine IPv6-Adresse in eckigen Klammern."""
    try:
        if ipaddress.ip_address(address).version == 6:
            return "udp6:[{}]:{}".format(address, port)
    except ValueError:
        pass
    return "udp:{}:{}".format(address, port)


def _quoted(text):
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def settings_file(access, secret, secret2=""):
    """Der Inhalt der Datei snmp.conf für diesen Zugang: wer sich anmeldet und wie."""
    options = access.get("options") or {}
    auth = options.get("auth") if options.get("auth") in AUTH else "SHA"
    priv = options.get("priv") if options.get("priv") in PRIV else "AES"
    lines = ["defVersion 3", "defSecurityName " + access["username"],
             "defSecurityLevel " + ("authNoPriv" if priv == "none" else "authPriv"),
             "defAuthType " + auth, "defAuthPassphrase " + _quoted(secret)]
    if priv != "none":
        lines += ["defPrivType " + priv, "defPrivPassphrase " + _quoted(secret2 or secret)]
    return "\n".join(lines) + "\n"


def command_line(access, oid, hexa=False):
    """Der Aufruf, wie er an das Programm geht – ohne Benutzer und Passwörter."""
    return [binary() or "snmpbulkwalk", "-r", str(RETRIES), "-t", str(WAIT), "-On", "-Oe", "-Ot"] + (["-Ox"] if hexa else []) + [
        target(access["address"], access.get("port") or 161), oid]


def reason(text):
    """Die Meldung des Programms ohne seine Nebengeräusche, gekürzt."""
    lines = [line.strip() for line in (text or "").splitlines() if not NOISE.search(line)]
    return " ".join(lines)[:300]


def cause_of(text):
    for cause, pattern in CAUSES:
        if pattern.search(text or ""):
            return cause
    return ""


def _value(kind, text):
    text = text.strip()
    if kind in ("Hex-STRING",):
        return bytes.fromhex("".join(text.split())).hex()
    if kind == "STRING" or (kind is None and text.startswith('"')):
        if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
            text = text[1:-1]
        return text.replace('\\"', '"').replace("\\\\", "\\")
    if kind in NUMBERS or kind is None:
        try:
            return int(text.split()[0]) if text else None
        except ValueError:
            return text
    return text


def parse(output):
    """Ausgabe von snmpbulkwalk -> [(Nummer ohne führenden Punkt, Wert)]. Ein Wert kann über mehrere Zeilen gehen."""
    chunks = []
    for line in (output or "").splitlines():
        if re.match(r"\.\d+(\.\d+)* = ", line):
            chunks.append(line)
        elif chunks:
            chunks[-1] += "\n" + line
    found = []
    for chunk in chunks:
        match = LINE.fullmatch(chunk)
        if not match:
            continue
        oid, kind, text = match.group(1)[1:], match.group(2), match.group(3)
        if kind is None and text.startswith(("No Such", "No more variables")):
            continue                    # das Gerät kennt diese Nummer nicht
        found.append((oid, _value(kind, text)))
    return found


def walk(access, secret, oid, secret2="", hexa=False):
    """Liest alles unterhalb von ``oid``: [(Nummer, Wert)]. ``hexa``: Zeichenketten kommen als Hexziffern (für
    Hardware-Adressen, die sonst je nach Inhalt als Text gelesen würden). Wirft ``SnmpError``."""
    if not OID.fullmatch(oid) or not USER.fullmatch(access.get("username") or ""):
        raise SnmpError("Diese Abfrage gibt es nicht.")
    if not binary():
        raise SnmpError("Das Programm «snmpbulkwalk» ist nicht installiert.")
    config.RUN_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder = tempfile.mkdtemp(prefix="snmp-", dir=config.RUN_DIR)
    try:
        path = os.path.join(folder, "snmp.conf")
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="ascii") as fh:
            fh.write(settings_file(access, secret, secret2))
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "SNMPCONFPATH": folder,
               "SNMP_PERSISTENT_DIR": os.path.join(folder, "var"), "MIBS": "", "HOME": folder}
        env.update({k: v for k, v in os.environ.items() if k.startswith("FAKE_SNMP_")})       # Stellschrauben der Tests
        try:
            out = subprocess.run(command_line(access, oid, hexa), env=env, capture_output=True, stdin=subprocess.DEVNULL,
                                 timeout=(WAIT + 1) * (RETRIES + 1) * 6 + 30)
        except subprocess.TimeoutExpired:
            raise SnmpError("snmpbulkwalk ist nicht fertig geworden.", "silent")
        except OSError as exc:
            raise SnmpError(str(exc))
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    stdout, stderr = out.stdout.decode("utf-8", "replace"), out.stderr.decode("utf-8", "replace")
    said = reason(stderr)
    if out.returncode != 0 or cause_of(said) or cause_of(stdout[:400]):
        text = said or reason(stdout[:400]) or "snmpbulkwalk meldet Fehler {}.".format(out.returncode)
        raise SnmpError(text, cause_of(text))
    return parse(stdout)
