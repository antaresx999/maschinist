"""SSH zu den Servern über das Programm ``ssh`` (OpenSSH).

Maschinist hat ein eigenes Schlüsselpaar. Der private Schlüssel liegt verschlüsselt in der Datenbank (Tresor) und
steht nur für die Dauer eines Aufrufs als Datei da, die allein der Dienst lesen kann. Der öffentliche Schlüssel kommt
auf die Server – dort an einen eigenen Benutzer gebunden, der damit nur ein einziges Programm starten kann
(``maschinist-lesen``, siehe app/static/maschinist-lesen.sh). Was Maschinist auf einem Server tun kann, legt also der
Server fest, nicht Maschinist.

Den Schlüssel eines Servers merkt Maschinist erst, wenn ihn ein Administrator bestätigt hat; zeigt der Server später
einen anderen, kommt keine Verbindung zustande.

Wie bei ipmitool gilt: Jeder Aufruf lässt sich auf der Befehlszeile nachstellen.
"""
import base64
import hashlib
import os
import re
import shutil
import subprocess
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import config, vault

TIMEOUT = 40
CONNECT_TIMEOUT = 10
PURPOSE = "ssh:key"
ALIAS = "maschinist-ziel"       # unter diesem Namen steht der Schlüssel des Servers in der Datei für ssh
# Was Maschinist von einem Server verlangt – mehr kennt auch das Programm dort nicht. Je Auftrag: woran eine Angabe
# dazu erkannt wird (None: der Auftrag hat keine).
PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.:-]{0,99}")         # der Name eines Pakets, wie ihn auch die Programme auf dem Server prüfen
UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9@_.:-]{0,191}\.service")     # der Name eines Dienstes von systemd
# Der Name einer Datei: ein ganzer Pfad ohne Leerzeichen, ohne «.» und «..» als Teil; der Name einer Aktion
FILE = re.compile(r"(?:/(?![.]{1,2}(?:[/ ]|$))[A-Za-z0-9._@+,-]+){1,60}")
ACTION = re.compile(r"[a-z][a-z0-9_-]{0,31}")
VERBS = {"lesen": None, "updates": None, "listen": None, "neustart": None, "freigaben": None,
         "einspielen": re.compile(r"alles|sicherheit|voll|aufraeumen"), "stand": re.compile(r"[0-9]{1,12}"),
         "sperren": PACKAGE, "entsperren": PACKAGE, "dienst": UNIT,
         # Anwendungen: Zustand von bis zu zwanzig Diensten lesen; einen freigegebenen Dienst schalten; sein Protokoll lesen
         "dienste": re.compile(r"{0}( {0}){{0,19}}".format(UNIT.pattern)),
         "app": re.compile(r"(start|stop|restart|reload) " + UNIT.pattern),
         "protokoll": re.compile(UNIT.pattern + r"( [0-9]{1,3})?"),
         # eine freigegebene Datei lesen oder – mit der Prüfsumme der Fassung, die ersetzt wird – neu schreiben; eine Aktion auslösen
         "datei": re.compile("lesen " + FILE.pattern + "|schreiben " + FILE.pattern + " [0-9a-f]{64}"),
         "aktion": ACTION,
         # dieselbe Aktion als eigener Lauf auf dem Server (für alles, was länger dauert) und sein Stand ab einer Stelle
         "starten": ACTION, "verlauf": re.compile(ACTION.pattern + " [0-9]{1,12}")}
LOCKED, BUSY = 65, 75           # Rückgaben des Programms auf dem Server: nicht freigegeben; es läuft gerade ein Update
UNLISTED = 67                   # der Dienst, die Datei oder die Aktion steht auf dem Server nicht in der Liste der Freigaben
CHANGED, NOFILE = 68, 72        # die Datei hat sich inzwischen geändert; es gibt sie nicht als gewöhnliche Datei (oder sie ist zu gross)
CODES = {BUSY: "busy", UNLISTED: "unlisted", CHANGED: "changed", NOFILE: "nofile"}
PREFERRED = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512", "ssh-rsa")
KEY_LINE = re.compile(r"(ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|ssh-rsa|rsa-sha2-(?:256|512)) ([A-Za-z0-9+/]{40,}={0,2})")

# Woran ein Aufruf scheitert: Schlüssel der Ursache -> woran sie in der Meldung von ssh zu erkennen ist
CAUSES = (
    ("hostkey", re.compile(r"host key verification failed|remote host identification has changed|no matching host key", re.I)),
    ("auth", re.compile(r"permission denied|too many authentication failures|no supported authentication", re.I)),
    ("silent", re.compile(r"connection refused|connection timed out|operation timed out|no route to host|network is unreachable|"
                          r"could not resolve hostname|name or service not known|connection closed by|connection reset", re.I)),
)


class SshError(RuntimeError):
    """ssh ist gescheitert; der Text nennt den Grund in den Worten von ssh. ``cause``: 'auth' (der Server nimmt den
    Schlüssel nicht an), 'hostkey' (der Server zeigt einen anderen Schlüssel als bestätigt), 'silent' (keine
    Verbindung), 'script' (auf dem Server antwortet nicht das erwartete Programm) oder '' (unbekannt)."""

    def __init__(self, text, cause="", code=None):
        super().__init__(text)
        self.cause, self.code = cause, code


def binary():
    return config.SSH_BIN or shutil.which("ssh") or ""


def keyscan_binary():
    return config.SSH_KEYSCAN_BIN or shutil.which("ssh-keyscan") or ""


def cause_of(text):
    return next((key for key, pattern in CAUSES if pattern.search(text or "")), "")


# --------------------------------------------------------------------------- #
# Das Schlüsselpaar von Maschinist
# --------------------------------------------------------------------------- #

def _generate():
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()).decode("ascii")
    public = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode("ascii")
    return private, public + " maschinist"


def keypair(conn):
    """(privater Schlüssel, öffentlicher Schlüssel) von Maschinist – beim ersten Mal erzeugt. Der private liegt
    verschlüsselt in der Datenbank und geht mit ihr in die Sicherung."""
    rows = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM settings WHERE key IN ('ssh.private', 'ssh.public')")}
    if "ssh.private" in rows and "ssh.public" in rows:
        return vault.decrypt(rows["ssh.private"], PURPOSE), rows["ssh.public"]
    private, public = _generate()
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('ssh.private', ?)", (vault.encrypt(private, PURPOSE),))
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('ssh.public', ?)", (public,))
    return private, public


def public_key(conn):
    """Der öffentliche Schlüssel – ohne den privaten anzufassen. So bleibt eine Seite auch dann lesbar, wenn sich der
    private nach einer Wiederherstellung mit fremdem Tresor nicht mehr entschlüsseln lässt."""
    row = conn.execute("SELECT value FROM settings WHERE key='ssh.public'").fetchone()
    return row["value"] if row else keypair(conn)[1]


def fingerprint(key_line):
    """«ssh-ed25519 AAAA…» -> «SHA256:…», so wie ``ssh-keygen -lf`` und die Anmeldung von ssh ihn zeigen."""
    match = KEY_LINE.search(key_line or "")
    if not match:
        return ""
    try:
        digest = hashlib.sha256(base64.b64decode(match.group(2), validate=True)).digest()
    except ValueError:
        return ""
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


# --------------------------------------------------------------------------- #
# Der Schlüssel des Servers
# --------------------------------------------------------------------------- #

def _env():
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"}
    env.update({k: v for k, v in os.environ.items() if k.startswith("FAKE_SSH_")})      # Stellschrauben der Tests
    return env


def scan(address, port=22):
    """Fragt den Server nach seinem Schlüssel: «<Art> <Schlüssel>» – der beste, den er anbietet. Das ist noch kein
    Vertrauen: Ein Administrator vergleicht den Fingerabdruck und bestätigt ihn. Wirft ``SshError``."""
    if not keyscan_binary():
        raise SshError("Das Programm «ssh-keyscan» ist nicht installiert.")
    try:
        out = subprocess.run([keyscan_binary(), "-T", str(CONNECT_TIMEOUT), "-p", str(port), "--", address], env=_env(),
                             capture_output=True, text=True, timeout=CONNECT_TIMEOUT * 4, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise SshError("Der Server hat seinen Schlüssel nicht genannt (keine Antwort).", "silent")
    except OSError as exc:
        raise SshError(str(exc))
    found = {}
    for line in out.stdout.splitlines():
        match = KEY_LINE.search(line)
        if match and not line.lstrip().startswith("#"):
            found.setdefault(match.group(1), "{} {}".format(match.group(1), match.group(2)))
    for kind in PREFERRED:
        if kind in found:
            return found[kind]
    raise SshError("Unter dieser Adresse nennt kein SSH-Dienst seinen Schlüssel.", "silent")


# --------------------------------------------------------------------------- #
# Aufruf
# --------------------------------------------------------------------------- #

def command_line(access, key_file, hosts_file, verb, arg=None):
    """Der Aufruf als Liste. Nichts aus der eigenen Einstellung von ssh gilt (-F /dev/null), kein Agent, kein Passwort,
    kein Weiterleiten; angenommen wird nur der bestätigte Schlüssel des Servers."""
    options = ["BatchMode=yes", "ConnectTimeout={}".format(CONNECT_TIMEOUT), "IdentitiesOnly=yes", "IdentityAgent=none",
               "PreferredAuthentications=publickey", "PasswordAuthentication=no", "StrictHostKeyChecking=yes",
               "UserKnownHostsFile={}".format(hosts_file), "GlobalKnownHostsFile=/dev/null", "HostKeyAlias=" + ALIAS,
               "ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes", "ServerAliveInterval=10", "ServerAliveCountMax=2",
               "LogLevel=ERROR"]
    argv = [binary(), "-T", "-F", "/dev/null", "-i", str(key_file), "-p", str(access.get("port") or 22), "-l", access["username"]]
    for option in options:
        argv += ["-o", option]
    return argv + ["--", access["address"], verb] + ([arg] if arg is not None else [])


def _private_file(folder, name, text):
    path = os.path.join(folder, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(text)
    return path


def reason(text, limit=300):
    lines = [line.strip() for line in (text or "").splitlines() if line.strip() and not line.startswith(("Warning: Permanently added", "debug"))]
    return " ".join(lines[-2:])[-limit:]


def run(access, private_key, verb, arg=None, timeout=TIMEOUT, lossless=False, data=None):
    """Lässt auf dem Server das Programm von Maschinist laufen und gibt seine Ausgabe zurück. Wirft ``SshError`` –
    mit ``cause`` 'locked', wenn der Server den Auftrag nicht freigegeben hat, und 'busy', wenn dort gerade ein Update
    läuft. ``lossless``: Die Ausgabe eines Updates kommt in Stücken, die mitten in einem Zeichen enden können; so
    gelesen, lassen sich die Stücke später wieder zu ganzen Zeichen fügen (``whole``). ``data``: Bytes für die
    Standardeingabe des Programms – so kommt der Inhalt einer Datei auf den Server, nie über die Befehlszeile."""
    wanted = VERBS.get(verb, False)
    if wanted is False or (wanted is None) != (arg is None) or (wanted is not None and not wanted.fullmatch(str(arg))):
        raise SshError("Diesen Auftrag gibt es nicht.")
    if not binary():
        raise SshError("Das Programm «ssh» ist nicht installiert.")
    host_key = (access.get("options") or {}).get("host_key") or ""
    if not KEY_LINE.fullmatch(host_key):
        raise SshError("Der Schlüssel des Servers ist noch nicht bestätigt.", "unconfirmed")
    config.RUN_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder = tempfile.mkdtemp(prefix="ssh-", dir=config.RUN_DIR)
    try:
        key_file = _private_file(folder, "schluessel", private_key if private_key.endswith("\n") else private_key + "\n")
        hosts_file = _private_file(folder, "server", "{} {}\n".format(ALIAS, host_key))
        try:
            out = subprocess.run(command_line(access, key_file, hosts_file, verb, None if arg is None else str(arg)), env=_env(),
                                 capture_output=True, timeout=timeout, **({"stdin": subprocess.DEVNULL} if data is None else {"input": data}))
        except subprocess.TimeoutExpired:
            raise SshError("ssh ist nach {} Sekunden nicht fertig geworden.".format(timeout), "silent")
        except OSError as exc:
            raise SshError(str(exc))
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    stdout, stderr = out.stdout.decode("utf-8", "surrogateescape" if lossless else "replace"), out.stderr.decode("utf-8", "replace")
    if out.returncode != 0:
        said = reason(stderr) or reason(stdout) or "ssh meldet Fehler {}.".format(out.returncode)
        if out.returncode == 255:
            cause = cause_of(stderr)
        elif out.returncode == LOCKED or "sudo:" in stderr:
            cause = "locked"
        else:
            cause = CODES.get(out.returncode, "script")
        raise SshError(said, cause, out.returncode)
    return stdout


def whole(text):
    """Fügt Text, der mit ``lossless`` in Stücken gelesen wurde, zu lesbarem Text: Was in zwei Stücken ankam, ist wieder
    ein Zeichen; was wirklich kein Text ist, wird zum Ersatzzeichen."""
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def sweep():
    """Räumt Dateien weg, die ein abgebrochener Aufruf liegen liess (etwa nach einem Stromausfall)."""
    if config.RUN_DIR.is_dir():
        for entry in config.RUN_DIR.iterdir():
            if entry.name.startswith("ssh-"):
                shutil.rmtree(entry, ignore_errors=True)
