#!/usr/bin/env python3
"""Nachgestelltes «ssh» und «ssh-keyscan» für die Tests: antwortet wie ein Linux-Server, auf dem das Programm
«maschinist-lesen» eingerichtet ist – mit erfundenen Werten.

Als «ssh-keyscan» läuft es, wenn es unter einem Namen aufgerufen wird, der auf «keyscan.py» endet.
Wie das echte ssh prüft es, dass die Schlüsseldatei nur dem Aufrufer gehört und dass der Schlüssel des Servers in der
übergebenen Datei steht. Stellschrauben über die Umgebung:
  FAKE_SSH_DOWN=1      unter der Adresse antwortet niemand (auch bei Adressen, die mit 192.0.2.9 beginnen)
  FAKE_SSH_DENIED=1    der Server nimmt den Schlüssel nicht an (auch beim Benutzer «fremd»)
  FAKE_SSH_NEWKEY=1    der Server zeigt einen anderen Schlüssel als bisher (neu aufgesetzt)
  FAKE_SSH_NOSCRIPT=1  der Schlüssel ist nicht an «maschinist-lesen» gebunden: Es antwortet eine gewöhnliche Shell
  FAKE_SSH_CUT=1       die Antwort bricht mittendrin ab
  FAKE_SSH_FULL=1      eine Platte ist fast voll
  FAKE_SSH_FAILED=1    ein Dienst ist fehlgeschlagen, ein Neustart steht aus
  FAKE_SSH_NOAPT=1     der Server hat keinen Paketverwalter, den Maschinist kennt
  FAKE_SSH_OLD=1       auf dem Server liegt noch die erste Fassung von «maschinist-lesen» (ohne ZFS-Pools)
  FAKE_SSH_LOCKED=1    das Einspielen ist auf dem Server nicht freigegeben
  FAKE_SSH_STATE=<Datei>  darin merkt sich der nachgestellte Server seinen Update-Lauf, seine gesperrten Pakete und ob er
                       neu gestartet wurde – je Adresse für sich (die übliche Adresse der Tests steht zuoberst)
  FAKE_SSH_FAIL_AT=<Adresse>  der Update-Lauf des Servers unter dieser Adresse scheitert (Rückgabe 100)
  FAKE_SSH_UNUSED=1    zwei Pakete braucht niemand mehr, bis ein Lauf aufgeräumt hat
  FAKE_SSH_RC=<Zahl>   der Update-Lauf endet mit dieser Rückgabe statt mit 0
  FAKE_SSH_FLAKY=1     jede zweite Nachfrage nach dem Stand scheitert (der SSH-Dienst wird gerade erneuert)
  FAKE_SSH_KEPT=1      ein Paket hält apt zurück: «alles» lässt es liegen, erst «voll» spielt es ein
  FAKE_SSH_PFLEGEN=<n> auf dem Server liegt noch diese ältere Fassung von «maschinist-pflegen»: 1 kennt «voll» nicht,
                       2 räumt nicht auf und sperrt keine Pakete, 3 startet keine Dienste neu, 4 schaltet keine
                       Dienste von Anwendungen
  FAKE_SSH_STUBBORN=1  der fehlgeschlagene Dienst fällt beim Neustart gleich wieder um
  FAKE_SSH_UNLISTED=1  der Server hat keinen Dienst zum Schalten freigegeben (sonst: «muster-app.service»)
  FAKE_SSH_APPFAIL=1   der Dienst der Anwendung kommt beim Starten nicht hoch
  FAKE_SSH_NORELOAD=1  der Dienst der Anwendung kann seine Einstellungen nicht neu laden
  FAKE_SSH_LESEN=<n>   auf dem Server liegt noch diese ältere Fassung von «maschinist-lesen»: 8 kennt weder Freigaben
                       noch Dateien und Aktionen, 9 startet keine Aktion als eigenen Lauf
  FAKE_SSH_UPDATE=1    für die Anwendung steht ein Update bereit, bis ihre Aktion «app-update» gelaufen ist
  FAKE_SSH_CHECKFAIL=1 die Prüfung auf ein Update scheitert
  FAKE_SSH_NOFILES=1   der Server hat keine Datei und keine Aktion freigegeben (sonst: siehe FILES und ACTIONS)
  FAKE_SSH_UNSAFE=1    die Listen der Freigaben gehören nicht root – sie zählen nicht
  FAKE_SSH_ELSEWHERE=1 jemand hat die Datei auf dem Server geändert, seit Maschinist sie gelesen hat
Steht in der Konfigurationsdatei der Anwendung das Wort «kaputt», kommt ihr Dienst beim Starten nicht hoch.
  FAKE_SSH_LOG=<Datei> schreibt jeden Aufruf in diese Datei
"""
import base64
import hashlib
import json
import os
import re
import stat
import sys


def _key(seed):
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 " + bytes((seed * 7 + n * 13) % 256 for n in range(32))
    return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii")


HOST_KEY, NEW_KEY = _key(1), _key(2)        # erfundene Schlüssel des Servers: der bisherige und der nach dem Neuaufsetzen
ALIAS = "maschinist-ziel"

READ = """maschinist-lesen 10 lesen
[os]
name=Debian GNU/Linux 13 (trixie)
id=debian
kernel=6.12.48+muster-amd64
arch=x86_64
hostname=muster1
uptime={uptime}
cpus=8
reboot={reboot}
pflegen={pflegen}
[load]
1=0.42
5=0.37
15=0.30
[cpu]
busy=63
[mem]
MemTotal=32768000
MemAvailable=24576000
SwapTotal=4096000
SwapFree=4096000
[disk]
/dev/sda2|ext4|102400000|40960000|56320000|/
/dev/sda1|vfat|524288|8192|516096|/boot/efi
/dev/mapper/daten|xfs|1048576000|{used}|{free}|/srv
tank/ablage|zfs|2097152000|419430400|1677721600|/mnt/ablage mit leerzeichen
tank|zpool|3865470566|2319282340|1546188226|tank
[failed]
{failed}[ende]
"""

UPDATES = """maschinist-lesen 10 updates
[updates]
manager=apt
lists=1797000000
[packages]
libmuster3/stable-security 3.0.17-1~deb13u2 amd64 [upgradable from: 3.0.17-1~deb13u1]
muster-werkzeug/stable 2.41-5 amd64 [upgradable from: 2.41-4]
linux-image-muster/stable-security,stable-updates 6.12.57-1 amd64 [upgradable from: 6.12.48-1]
neues-paket/stable 1.0-1 all
[kept]
[held]
[unused]
[ende]
"""
APP_UNIT = "muster-app.service"     # der Dienst der Muster-Anwendung auf dem nachgestellten Server
KEPT = "muster-werkzeug"        # das Paket, das apt zurückhält, wenn FAKE_SSH_KEPT gesetzt ist
UNUSED = ("linux-image-muster-alt", "libmuster2")     # was niemand mehr braucht, wenn FAKE_SSH_UNUSED gesetzt ist
DEFAULT = "192.0.2.21"          # die Adresse, unter der die Tests ihren einen Server anlegen
PACKAGE_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789+.:-")
APP_CONF = "/etc/muster-app/muster.conf"
# Was der nachgestellte Server freigibt: Dateien (Pfad -> Inhalt; None: Die Datei gibt es nicht) und Aktionen
FILES = {APP_CONF: "# Muster-Anwendung – Größe geprüft\nport = 8080\npasswort = erfunden-und-geheim\n".encode("utf-8"),
         "/etc/muster-app/bild.bin": b"\x89PNG\x00\x01\x02",
         "/etc/muster-app/fehlt.conf": None}
ACTIONS = {"cache-leeren": "/usr/local/bin/muster-app cache --leeren=alles", "kaputt": "/bin/false", "lange-sache": "sleep 600",
           "app-update": "/usr/local/sbin/muster-app-update", "app-pruefen": "/usr/local/sbin/muster-app-update --pruefen",
           "kopiert": "/pfad/zum/befehl"}       # die Zeile der Anleitung, kopiert, ohne den Befehl einzusetzen
# Was eine Aktion ausgibt, wenn sie als eigener Lauf läuft – in kleinen Stücken wie die Ausgabe eines Updates
ACTION_LOG = "== {name}\nSchritt 1 von 3 – Größe geprüft\nSchritt 2 von 3\n[ende]\nSchritt 3 von 3\nfertig\n"


# Die Ausgabe eines Update-Laufs, wie apt sie schreibt – erfunden. Der nachgestellte Server gibt sie in kleinen Stücken
# heraus, die mitten in einer Zeile und mitten in einem Zeichen enden.
RUN_LOG = """== Paketlisten neu laden
Hit:1 http://deb.beispiel.ch/debian stable InRelease
Reading package lists...
== Updates einspielen
Reading package lists...
Building dependency tree...
The following packages will be upgraded:
  libmuster3 linux-image-muster muster-werkzeug neues-paket
4 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Setting up libmuster3 (3.0.17-1~deb13u2) ...
Setting up muster-werkzeug (2.41-5) ...
[Fortschritt] 75 % – Größe geprüft
Setting up linux-image-muster (6.12.57-1) ...
== Aufräumen: Pakete entfernen, die niemand mehr braucht (autoremove)
0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
== Aufräumen: veraltete Paketdateien löschen (autoclean)
== Ein Neustart ist nötig.
== Fertig, Rückgabe {rc}
"""
RUN_ID, STEP = "20261213-120000", 97


def fail(text, code=255):
    sys.stderr.write(text + "\n")
    sys.exit(code)


def log(args):
    path = os.environ.get("FAKE_SSH_LOG")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(" ".join(args) + "\n")


def keyscan(args):
    log(["ssh-keyscan"] + args)
    address = args[-1]
    if os.environ.get("FAKE_SSH_DOWN") or address.startswith("192.0.2.9"):
        sys.exit(1)
    key = NEW_KEY if os.environ.get("FAKE_SSH_NEWKEY") else HOST_KEY
    print("# {}:22 SSH-2.0-OpenSSH_10.0 nachgestellt".format(address))
    print("{} ssh-rsa {}".format(address, base64.b64encode(b"\x00\x00\x00\x07ssh-rsa" + bytes(60)).decode("ascii")))
    print("{} {}".format(address, key))


def main():
    args = sys.argv[1:]
    if sys.argv[0].endswith("keyscan.py"):
        return keyscan(args)
    log(["ssh"] + args)
    options, flags, rest = {}, set(), []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--":
            rest = args[index + 1:]
            break
        if arg == "-T":
            flags.add(arg)
            index += 1
        elif arg == "-o":
            name, _, value = args[index + 1].partition("=")
            options[name] = value
            index += 2
        else:
            options[arg] = args[index + 1]
            index += 2
    if len(rest) not in (2, 3) or "-T" not in flags or options.get("-F") != "/dev/null" or options.get("BatchMode") != "yes":
        fail("usage: ssh … (unerwarteter Aufruf)")
    address, verb, arg = rest[0], rest[1], rest[2] if len(rest) == 3 else None
    target = "{} port {}".format(address, options.get("-p", "22"))
    if os.environ.get("FAKE_SSH_DOWN") or address.startswith("192.0.2.9"):
        fail("ssh: connect to host {}: Connection refused".format(target))
    # wie das echte ssh: Die Schlüsseldatei darf niemand sonst lesen können
    key_file = options.get("-i", "")
    try:
        mode = stat.S_IMODE(os.stat(key_file).st_mode)
        with open(key_file, encoding="ascii") as fh:
            private = fh.read()
    except OSError:
        fail("Warning: Identity file {} not accessible: No such file or directory.".format(key_file))
    if mode & 0o077:
        fail("Permissions 0{:o} for '{}' are too open.\nLoad key: bad permissions".format(mode, key_file))
    if "BEGIN OPENSSH PRIVATE KEY" not in private:
        fail("Load key \"{}\": invalid format".format(key_file))
    # der Schlüssel des Servers muss bestätigt sein
    key = NEW_KEY if os.environ.get("FAKE_SSH_NEWKEY") else HOST_KEY
    try:
        with open(options.get("UserKnownHostsFile", ""), encoding="ascii") as fh:
            known = fh.read().splitlines()
    except OSError:
        known = []
    if options.get("StrictHostKeyChecking") != "yes" or options.get("HostKeyAlias") != ALIAS:
        fail("usage: ssh … (ohne Prüfung des Schlüssels)")
    if "{} {}".format(ALIAS, key) not in known:
        if any(line.startswith(ALIAS + " ") for line in known):
            fail("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
                 "Host key verification failed.")
        fail("No ED25519 host key is known for {} and you have requested strict checking.\nHost key verification failed.".format(ALIAS))
    if os.environ.get("FAKE_SSH_DENIED") or options.get("-l") == "fremd":
        fail("{}@{}: Permission denied (publickey).".format(options.get("-l"), address))
    if os.environ.get("FAKE_SSH_NOSCRIPT"):
        fail("sh: 1: {}: not found".format(verb), 127)
    root = int(os.environ.get("FAKE_SSH_PFLEGEN") or 7)        # die Fassung von «maschinist-pflegen» auf dem Server
    script = int(os.environ.get("FAKE_SSH_LESEN") or 10)       # die Fassung von «maschinist-lesen»
    if script != 10:
        real_write = sys.stdout.write
        sys.stdout.write = lambda text: real_write(text.replace("maschinist-lesen 10 ", "maschinist-lesen {} ".format(script), 1))
    allowed = {"lesen": None, "updates": None, "listen": None, "neustart": None, "einspielen": ("alles", "sicherheit", "voll", "aufraeumen"),
               "stand": "zahl", "sperren": "paket", "entsperren": "paket", "dienst": "dienst", "dienste": "dienste", "app": "app",
               "protokoll": "protokoll", "freigaben": None, "datei": "datei", "aktion": "aktion", "starten": "aktion", "verlauf": "verlauf"}
    path = r"(?:/(?![.]{1,2}(?:[/ ]|$))[A-Za-z0-9._@+,-]+)+"
    unit = r"[A-Za-z0-9][A-Za-z0-9@_.:-]{0,191}\.service"
    want = allowed.get(verb, False)
    if want is False or (want is None) != (arg is None) or (want == "zahl" and not arg.isdigit()) or (isinstance(want, tuple) and arg not in want) \
            or (want == "paket" and (not set(arg) <= PACKAGE_CHARS or not arg[:1].isalnum() or len(arg) > 100)) \
            or (want == "dienst" and not re.fullmatch(unit, arg)) \
            or (want == "dienste" and not re.fullmatch(r"{0}( {0}){{0,19}}".format(unit), arg)) \
            or (want == "app" and not re.fullmatch(r"(start|stop|restart|reload) " + unit, arg)) \
            or (want == "protokoll" and not re.fullmatch(unit + r"( [0-9]{1,4})?", arg)) \
            or (want == "datei" and not re.fullmatch("lesen " + path + "|schreiben " + path + " [0-9a-f]{64}", arg)) \
            or (want == "aktion" and not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", arg)) \
            or (want == "verlauf" and not re.fullmatch(r"[a-z][a-z0-9_-]{0,31} [0-9]{1,12}", arg)) \
            or (script < 9 and verb in ("freigaben", "datei", "aktion")) or (script < 10 and verb in ("starten", "verlauf")) \
            or (os.environ.get("FAKE_SSH_OLD") and verb in ("dienste", "app", "protokoll", "freigaben", "datei", "aktion")):
        fail("maschinist-lesen: Dieser Auftrag ist nicht erlaubt.", 64)
    # was der nachgestellte Server sich merkt: seinen Update-Lauf und ob er seither neu gestartet wurde
    memory = os.environ.get("FAKE_SSH_STATE")
    everything = {}
    if memory and os.path.exists(memory):
        with open(memory, encoding="utf-8") as fh:
            everything = json.load(fh)
    state = everything if address == DEFAULT else everything.setdefault("others", {}).setdefault(address, {})

    def remember(**changes):
        state.update(changes)
        if memory:
            with open(memory, "w", encoding="utf-8") as fh:
                json.dump(everything, fh)

    locked = bool(os.environ.get("FAKE_SSH_LOCKED"))
    rc = "100" if os.environ.get("FAKE_SSH_FAIL_AT") == address else os.environ.get("FAKE_SSH_RC", "0")
    log_bytes = RUN_LOG.format(rc=rc).encode("utf-8")
    shown = min(len(log_bytes), state.get("asked", 0) * STEP) if state.get("run") else 0
    running = bool(state.get("run")) and shown < len(log_bytes)
    finished = bool(state.get("run")) and not running
    released = [] if os.environ.get("FAKE_SSH_UNLISTED") else [APP_UNIT]
    stopped = state.get("stopped", [])
    if verb == "dienste":
        out = ["maschinist-lesen 10 dienste"]
        for name in arg.split(" "):
            out.append("[dienst {}]".format(name))
            out.append("frei={}".format(1 if name in released else 0))
            if name == APP_UNIT:
                up = name not in stopped
                out += ["LoadState=loaded", "ActiveState={}".format("active" if up else state.get("app_state", "inactive")),
                        "SubState={}".format("running" if up else "dead"), "Result=success", "MainPID={}".format(4711 if up else 0),
                        "MemoryCurrent={}".format(209715200 if up else "[not set]"), "CPUUsageNSec=73000000000", "NRestarts=2",
                        "ActiveEnterTimestamp=@1797000000", "UnitFileState=enabled",
                        "CanReload={}".format("no" if os.environ.get("FAKE_SSH_NORELOAD") else "yes"), "Description=Muster-Anwendung"]
            else:
                out += ["LoadState=not-found", "ActiveState=inactive", "SubState=dead", "Result=success", "MainPID=0",
                        "MemoryCurrent=[not set]", "CPUUsageNSec=[not set]", "NRestarts=0", "ActiveEnterTimestamp=", "UnitFileState=", "Description=" + name]
        sys.stdout.write("\n".join(out) + "\n[ende]\n")
        return
    # Dateien und Aktionen: was freigegeben ist und was in den Dateien steht (geschriebene Fassungen merkt sich der Server)
    nothing = bool(os.environ.get("FAKE_SSH_NOFILES") or os.environ.get("FAKE_SSH_UNSAFE"))
    written = {name: base64.b64decode(text) for name, text in state.get("files", {}).items()}
    content = {} if nothing else dict(FILES, **written)
    if verb == "freigaben":
        flag = "unsicher" if os.environ.get("FAKE_SSH_UNSAFE") else "fehlt" if nothing else "ok"
        out = ["maschinist-lesen 10 freigaben", "[listen]", "dateien=" + flag, "aktionen=" + flag, "[dateien]"] + sorted(content)
        out += ["[aktionen]"] + ([] if nothing else ["{}={}".format(name, command) for name, command in ACTIONS.items()])
        sys.stdout.write("\n".join(out) + "\n[ende]\n")
        return
    if verb in ("datei", "aktion", "starten", "verlauf"):
        if locked:
            fail("maschinist-lesen: Das Einspielen ist auf diesem Server nicht freigegeben.", 65)
        if root < 6 or (root < 7 and verb in ("starten", "verlauf")):
            fail("maschinist-pflegen: Dieser Auftrag ist nicht erlaubt.", 64)
        head = "maschinist-lesen 10 {}\n".format(verb)
    if verb in ("aktion", "starten"):
        if nothing or arg not in ACTIONS:
            fail("maschinist-pflegen: Die Aktion {} ist auf diesem Server nicht freigegeben (steht nicht in /etc/maschinist/aktionen).".format(arg), 67)
    updated = "app-update" in state.get("ran", [])
    if verb == "aktion":
        remember(ran=state.get("ran", []) + [arg])
        if arg == "app-pruefen":
            code, said = (3, "fatal: unable to access the repository") if os.environ.get("FAKE_SSH_CHECKFAIL") else \
                (10, "Fassung 2.1 steht bereit") if os.environ.get("FAKE_SSH_UPDATE") and not updated else (0, "Fassung 2.0 ist aktuell")
        else:
            code, said = {"cache-leeren": (0, "3 Einträge entfernt – Größe geprüft\n[ende]\nfertig"), "kaputt": (1, ""), "lange-sache": (124, "Terminated"),
                          "app-update": (0, "aktualisiert")}[arg]
        sys.stdout.write(head + "rueckgabe={}\n[ausgabe]\n{}\n[ende]\n".format(code, said))
        return
    # eine Aktion als eigener Lauf: Je Aktion merkt sich der Server den jüngsten; die Ausgabe kommt in Stücken
    runs = dict(state.get("action_runs", {}))
    if verb == "starten":
        mine = runs.get(arg)
        if mine and not mine.get("done"):
            sys.stdout.write(head + "auftrag={}\nneu=0\n[ende]\n".format(mine["id"]))
            return
        number = len(state.get("ran", [])) + 1
        runs[arg] = {"id": "20261219-{:06d}".format(number), "asked": 0, "done": False}
        remember(action_runs=runs, ran=state.get("ran", []) + [arg])
        sys.stdout.write(head + "auftrag={}\nneu=1\n[ende]\n".format(runs[arg]["id"]))
        return
    if verb == "verlauf":
        name, offset = arg.split(" ")
        mine = runs.get(name)
        if not mine:
            sys.stdout.write(head + "auftrag=\n[ende]\n")
            return
        mine["asked"] += 1
        text = ACTION_LOG.format(name=name).encode("utf-8")
        shown = min(len(text), mine["asked"] * 41)
        mine["done"] = shown >= len(text)
        remember(action_runs=runs)
        start = min(int(offset), shown)
        lines = ["auftrag=" + mine["id"], "laeuft={}".format(0 if mine["done"] else 1)]
        if mine["done"]:
            lines.append("rueckgabe={}".format({"kaputt": 1, "lange-sache": 124}.get(name, 0)))
        lines += ["bis={}".format(shown), "gesamt={}".format(shown)]
        sys.stdout.flush()
        sys.stdout.buffer.write((head + "\n".join(lines) + "\n[ausgabe]\n").encode("utf-8") + text[start:shown] + b"\n[ende]\n")
        return
    if verb == "datei":
        words = arg.split(" ")
        name = words[1]
        if name not in content:
            fail("maschinist-pflegen: Die Datei {} ist auf diesem Server nicht freigegeben (steht nicht in /etc/maschinist/dateien).".format(name), 67)
        if content[name] is None:
            fail("maschinist-pflegen: {} gibt es nicht als gewöhnliche Datei.".format(name), 72)
        raw = content[name] + (b"# von Hand ergaenzt\n" if os.environ.get("FAKE_SSH_ELSEWHERE") and words[0] == "schreiben" else b"")
        if words[0] == "lesen":
            sys.stdout.write(head + "rueckgabe=0\ngroesse={}\nsha256={}\nbesitzer=muster:muster\nrechte=640\ngeaendert=1797000000\n[ausgabe]\n{}[ende]\n".format(
                len(raw), hashlib.sha256(raw).hexdigest(), base64.encodebytes(raw).decode("ascii")))
            return
        if hashlib.sha256(raw).hexdigest() != words[2]:
            fail("maschinist-pflegen: {} hat sich inzwischen geändert – nichts geschrieben.".format(name), 68)
        new = base64.b64decode(sys.stdin.buffer.read())
        if len(new) > 262144:
            fail("maschinist-pflegen: Der neue Inhalt ist grösser als 256 KiB – nichts geschrieben.", 72)
        remember(files=dict(state.get("files", {}), **{name: base64.b64encode(new).decode("ascii")}))
        sys.stdout.write(head + "rueckgabe=0\ngroesse={}\nsha256={}\n[ende]\n".format(len(new), hashlib.sha256(new).hexdigest()))
        return
    if verb in ("listen", "neustart", "einspielen", "stand", "sperren", "entsperren", "dienst", "app", "protokoll"):
        if locked:
            fail("maschinist-lesen: Das Einspielen ist auf diesem Server nicht freigegeben.", 65)
        head = "maschinist-lesen 10 {}\n".format(verb)
        if (verb == "einspielen" and arg == "voll" and root < 2) or (root < 3 and (arg == "aufraeumen" or verb in ("sperren", "entsperren"))):
            fail("maschinist-pflegen: Dieser Auftrag ist nicht erlaubt.", 64)
        if verb in ("app", "protokoll"):
            if root < 5:
                fail("maschinist-pflegen: Dieser Auftrag ist nicht erlaubt.", 64)
            name = arg.split(" ")[-1] if verb == "app" else arg.split(" ")[0]
            if name not in released:
                fail("maschinist-pflegen: Der Dienst {} ist auf diesem Server nicht freigegeben (steht nicht in /etc/maschinist/dienste).".format(name), 67)
            if verb == "protokoll":
                sys.stdout.write(head + "rueckgabe=0\n[ausgabe]\n2026-12-13T10:00:00+0100 muster1 muster-app[4711]: gestartet\n"
                                 "2026-12-13T10:00:01+0100 muster1 muster-app[4711]: [ende]\n2026-12-13T10:00:02+0100 muster1 muster-app[4711]: "
                                 "lauscht auf Port 8080 – Größe geprüft\n[ende]\n")
                return
            action = arg.split(" ")[0]
            if action in ("start", "restart") and (os.environ.get("FAKE_SSH_APPFAIL") or b"kaputt" in (written.get(APP_CONF) or b"")):
                remember(stopped=sorted(set(stopped) | {name}), app_state="failed")
                sys.stdout.write(head + "rueckgabe=1\nzustand=failed\n[ausgabe]\nJob for {} failed because the control process exited with "
                                 "error code.\n[ende]\n".format(name))
                return
            if action == "stop":
                remember(stopped=sorted(set(stopped) | {name}), app_state="inactive")
                sys.stdout.write(head + "rueckgabe=0\nzustand=inactive\n[ausgabe]\n\n[ende]\n")
            else:
                if action == "reload" and os.environ.get("FAKE_SSH_NORELOAD"):
                    sys.stdout.write(head + "rueckgabe=1\nzustand=active\n[ausgabe]\nFailed to reload {0}: Job type reload is not applicable for "
                                     "unit {0}.\n[ende]\n".format(name))
                    return
                if action == "reload" and name in stopped:
                    sys.stdout.write(head + "rueckgabe=1\nzustand=inactive\n[ausgabe]\n{} is not active, cannot reload.\n[ende]\n".format(name))
                    return
                remember(stopped=sorted(set(stopped) - {name}))
                sys.stdout.write(head + "rueckgabe=0\nzustand=active\n[ausgabe]\n\n[ende]\n")
            return
        if verb == "dienst":
            if root < 4:
                fail("maschinist-pflegen: Dieser Auftrag ist nicht erlaubt.", 64)
            if not os.environ.get("FAKE_SSH_FAILED") or arg != "muster-dienst.service" or arg in state.get("restarted", []):
                fail("maschinist-pflegen: Der Dienst {} ist nicht fehlgeschlagen – nichts getan.".format(arg), 66)
            if os.environ.get("FAKE_SSH_STUBBORN"):
                sys.stdout.write(head + "rueckgabe=1\nzustand=failed\n[ausgabe]\nJob for {} failed because the control process exited with "
                                 "error code.\n[ende]\n".format(arg))
                return
            remember(restarted=state.get("restarted", []) + [arg])
            sys.stdout.write(head + "rueckgabe=0\nzustand=active\n[ausgabe]\n\n[ende]\n")
            return
        if verb in ("sperren", "entsperren"):
            held = set(state.get("held", []))
            held = held | {arg} if verb == "sperren" else held - {arg}
            remember(held=sorted(held))
            said = "{} set on hold.".format(arg) if verb == "sperren" else "Canceled hold on {}.".format(arg)
            sys.stdout.write(head + "rueckgabe=0\n[ausgabe]\n{}\n[ende]\n".format(said))
            return
        if verb == "listen":
            remember(listed=True)
            sys.stdout.write(head + "rueckgabe=0\n[ausgabe]\nHit:1 http://deb.beispiel.ch/debian stable InRelease\nReading package lists...\n[ende]\n")
        elif verb == "einspielen":
            if running:
                sys.stdout.write(head + "auftrag={}\nneu=0\n[ende]\n".format(state["run"]))
            else:
                remember(run=RUN_ID, mode=arg, asked=0)
                sys.stdout.write(head + "auftrag={}\nneu=1\n[ende]\n".format(RUN_ID))
        elif verb == "neustart":
            if running:
                fail("maschinist-pflegen: Es läuft gerade ein Update – kein Neustart.", 75)
            remember(rebooted=True)
            sys.stdout.write(head + "neustart=geplant\n[ende]\n")
        else:
            if not state.get("run"):
                sys.stdout.write(head + "auftrag=\n[ende]\n")
                return
            asked = state.get("asked", 0) + 1
            remember(asked=asked)
            if os.environ.get("FAKE_SSH_FLAKY") and asked % 2 == 0:
                fail("ssh: connect to host {}: Connection refused".format(target))
            shown = min(len(log_bytes), asked * STEP)
            start = min(int(arg), shown)
            lines = ["auftrag=" + state["run"], "laeuft={}".format(1 if shown < len(log_bytes) else 0)]
            if shown >= len(log_bytes):
                lines.append("rueckgabe=" + rc)
            lines += ["bis={}".format(shown), "gesamt={}".format(shown)]
            sys.stdout.flush()
            sys.stdout.buffer.write((head + "\n".join(lines) + "\n[ausgabe]\n").encode("utf-8") + log_bytes[start:shown] + b"\n[ende]\n")
        return
    done = finished and rc == "0"        # ein gelungener Lauf: nichts steht mehr aus …
    kept = bool(os.environ.get("FAKE_SSH_KEPT"))
    if verb == "updates":
        head = UPDATES.split("[packages]")[0]
        lines = UPDATES.split("[packages]\n")[1].split("[kept]")[0].splitlines()
        held = state.get("held", [])
        stays = set(held)                                                # … ausser dem, was gesperrt ist …
        if kept and state.get("mode") != "voll":
            stays.add(KEPT)                                              # … und dem, was apt zurückhält
        if done and state.get("mode") != "aufraeumen":
            lines = [line for line in lines if line.split("/")[0] in stays]
        back = [KEPT] if kept and any(line.startswith(KEPT + "/") for line in lines) else []
        unused = UNUSED if os.environ.get("FAKE_SSH_UNUSED") and not (done and root >= 3) else ()
        text = head + "\n".join(["[packages]"] + lines + ["[kept]"] + back + held + ["[held]"] + held + ["[unused]"] + list(unused) + ["[ende]"]) + "\n"
        if os.environ.get("FAKE_SSH_NOAPT"):
            text = head.replace("manager=apt", "manager=") + "[ende]\n"
    else:
        full, bad = bool(os.environ.get("FAKE_SSH_FULL")), bool(os.environ.get("FAKE_SSH_FAILED"))
        rebooted = bool(state.get("rebooted"))
        text = READ.format(used=1027604480 if full else 314572800, free=20971520 if full else 734003200,
                           failed="muster-dienst.service\n" if bad and "muster-dienst.service" not in state.get("restarted", []) else "", reboot=1 if bad or (done and not rebooted) else 0,
                           uptime=60 if rebooted else 1040220, pflegen=0 if locked else root)
    if os.environ.get("FAKE_SSH_OLD"):
        text = text.replace("maschinist-lesen 10 ", "maschinist-lesen 1 ").replace("tank|zpool|3865470566|2319282340|1546188226|tank\n", "")
        text = text.replace("pflegen={}\n".format(root), "").replace("[kept]\n", "").replace("[held]\n", "").replace("[unused]\n", "")
    if os.environ.get("FAKE_SSH_CUT"):
        text = text[:len(text) // 2]
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
