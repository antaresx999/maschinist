"""Textkonsole eines Servers über das Netz (IPMI 2.0, Serial over LAN).

Die Konsole ist die serielle Schnittstelle des Servers, die der BMC über das Netz weiterreicht. Maschinist lässt
dafür ``ipmitool … sol activate`` an einem eigenen Pseudo-Terminal laufen, merkt sich die letzte Ausgabe und reicht
sie an die Browser weiter, die zusehen; was dort getippt wird, geht an ipmitool.

Je System gibt es höchstens eine Sitzung – mehr lässt auch der BMC nicht zu. Sie gehört niemandem allein: Wer das
Recht hat, sieht dieselbe Konsole. Getippt wird nichts mitgeschrieben; ins Protokoll kommen nur Beginn und Ende.

Die Konsole läuft immer über IPMI, auch wenn Maschinist den BMC sonst über Redfish liest: Redfish kennt keine
Textkonsole.
"""
import json
import logging
import os
import pty
import subprocess
import termios
import threading
import time

from . import db, ipmi, systems, tasks

log = logging.getLogger("maschinist.console")

BUFFER = 256 * 1024         # so viel der letzten Ausgabe bleibt für Browser, die später dazukommen
CHUNK = 48 * 1024           # so viel geht höchstens in einem Stück an den Browser
INPUT_MAX = 4096            # so viel nimmt die Konsole in einem Stück an Eingabe an
IDLE = 600                  # Sekunden ohne Zuschauer, nach denen eine Sitzung von selbst endet
# ipmitool kennt Befehle, die mit einem Fluchtzeichen am Zeilenanfang beginnen (ab Werk «~»: «~.» trennt). Das darf
# einem beim Tippen nie zufällig passieren – in vi ist «~.» ein ganz gewöhnlicher Griff. Darum bekommt ipmitool ein
# Steuerzeichen als Fluchtzeichen, das keine Tastatur von selbst sendet, und die Eingabe wird davon befreit.
ESCAPE = "\x1e"
IPMI_PORT = 623


class ConsoleError(RuntimeError):
    """Die Konsole lässt sich nicht öffnen. ``key`` ist ein Schlüssel der Sprachdateien, ``reason`` der Wortlaut des
    BMC, ``cause`` die Ursache einer abgelehnten Anmeldung (wie ``ipmi.IpmiError.cause``)."""

    def __init__(self, key, reason="", cause=""):
        super().__init__(reason or key)
        self.key, self.reason, self.cause = key, reason, cause


class Session:
    """Eine laufende (oder eben beendete) Konsole: ein Prozess an einem Pseudo-Terminal und der Puffer seiner Ausgabe."""

    def __init__(self, system_id, system_name, argv, env, user):
        self.system_id, self.system_name = system_id, system_name
        self.started_by = user
        self.started_at = time.time()
        self.id = "{}-{}".format(system_id, int(self.started_at * 1000))
        self.closed, self.ended_at, self.exit_code, self.stopped_by = False, None, None, ""
        self._argv, self._env = argv, env
        self._lock = threading.Lock()
        self._buffer, self._start = bytearray(), 0          # _start: Stelle des ersten Bytes im Puffer, vom Beginn gezählt
        self._listeners = set()
        self._unwatched_since = self.started_at
        self._master = self._proc = None

    # -- Prozess ----------------------------------------------------------- #

    def start(self):
        master, slave = pty.openpty()
        try:
            # Was vor der Sitzung getippt wird, soll nicht als Echo zurückkommen; ipmitool stellt das Terminal danach
            # selbst auf «roh». Die Zeilenumbrüche seiner Meldungen bleiben, wie ein Terminal sie erwartet.
            attrs = termios.tcgetattr(slave)
            attrs[3] &= ~termios.ECHO
            termios.tcsetattr(slave, termios.TCSANOW, attrs)
            self._proc = subprocess.Popen(self._argv, env=self._env, stdin=slave, stdout=slave, stderr=slave,
                                          close_fds=True, start_new_session=True)
        except (OSError, termios.error) as exc:
            os.close(master)
            raise ConsoleError("con.err_start", str(exc))
        finally:
            os.close(slave)
        self._master = master
        self._env = None                                        # das Passwort bleibt nicht länger als nötig im Speicher
        threading.Thread(target=self._read_loop, name="konsole-{}".format(self.system_id), daemon=True).start()
        return self

    def _read_loop(self):
        while True:
            try:
                data = os.read(self._master, 65536)
            except OSError:                 # unter Linux endet ein Pseudo-Terminal so, wenn der Prozess weg ist
                data = b""
            if not data:
                break
            with self._lock:
                self._buffer += data
                extra = len(self._buffer) - BUFFER
                if extra > 0:
                    del self._buffer[:extra]
                    self._start += extra
            self._notify()
        try:
            self.exit_code = self._proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self.exit_code = self._proc.wait()
        with self._lock:
            self.closed, self.ended_at = True, time.time()
            try:
                os.close(self._master)
            except OSError:
                pass
            self._master = None
        self._notify()

    def _notify(self):
        with self._lock:
            listeners = list(self._listeners)
        for listener in listeners:
            try:
                listener()
            except Exception:              # ein Zuschauer, der weg ist, darf die anderen nicht aufhalten
                log.exception("Konsole: Zuschauer liess sich nicht benachrichtigen")

    # -- Zuschauer --------------------------------------------------------- #

    def add_listener(self, listener):
        with self._lock:
            self._listeners.add(listener)

    def remove_listener(self, listener):
        with self._lock:
            self._listeners.discard(listener)
            if not self._listeners:
                self._unwatched_since = time.time()

    @property
    def viewers(self):
        with self._lock:
            return len(self._listeners)

    def unwatched(self, now=None):
        """Sekunden, seit niemand mehr zusieht (0, solange jemand zusieht)."""
        with self._lock:
            return 0 if self._listeners else (now or time.time()) - self._unwatched_since

    def read_from(self, offset=None):
        """Ausgabe ab ``offset`` (Bytes seit Beginn der Sitzung): (Daten, neue Stelle, von vorn).

        ``von vorn`` heisst: Die Stelle liegt vor dem, was der Puffer noch hat (oder es gibt keine) – der Browser
        beginnt dann mit leerem Bildschirm und bekommt alles, was noch da ist.
        """
        with self._lock:
            end = self._start + len(self._buffer)
            fresh = offset is None or offset < self._start or offset > end
            begin = self._start if fresh else offset
            data = bytes(self._buffer[begin - self._start:begin - self._start + CHUNK])
            return data, begin + len(data), fresh

    def text(self):
        """Der Puffer als Text – für Tests und Fehlersuche."""
        with self._lock:
            return bytes(self._buffer).decode("utf-8", "replace")

    # -- Eingabe und Ende -------------------------------------------------- #

    def write(self, data):
        """Schickt Getipptes an die Konsole. Gibt zurück, ob es angenommen wurde."""
        data = bytes(data[:INPUT_MAX]).replace(ESCAPE.encode("ascii"), b"")
        with self._lock:
            if self.closed or self._master is None or not data:
                return False
            try:
                os.write(self._master, data)
            except OSError:
                return False
        return True

    def stop(self, by=""):
        """Beendet den Prozess. Gibt zurück, ob die Sitzung noch lief."""
        if self.closed or not self._proc:
            return False
        self.stopped_by = by or self.stopped_by
        try:
            self._proc.terminate()
        except OSError:
            pass
        deadline = time.time() + 5
        while not self.closed and time.time() < deadline:
            time.sleep(0.05)
        if not self.closed:
            try:
                self._proc.kill()
            except OSError:
                pass
        return True


# --------------------------------------------------------------------------- #
# Verwaltung der Sitzungen
# --------------------------------------------------------------------------- #

_sessions = {}              # Nummer des Systems -> Session (laufend oder vor kurzem beendet)
_info = {}                  # Nummer des Systems -> was der BMC zuletzt über seine Konsole gesagt hat
_guard = threading.Lock()


def get(system_id):
    with _guard:
        return _sessions.get(system_id)


def live(system_id):
    session = get(system_id)
    return session if session and not session.closed else None


def info(system_id):
    """Was der BMC beim letzten Öffnen über seine Konsole gesagt hat: {"enabled", "rate", "privilege"} – oder {}."""
    with _guard:
        return dict(_info.get(system_id) or {})


def _access(conn, system_id):
    """Der Zugang zum BMC für die Konsole. Sie läuft über IPMI – ist beim Zugang Redfish gewählt, gilt der übliche
    Port von IPMI statt des gespeicherten (der dann der von HTTPS ist)."""
    access = systems.accesses(conn, system_id).get("bmc")
    if not access:
        raise ConsoleError("con.err_no_access")
    access["options"] = json.loads(access.get("options") or "{}")
    if (access["options"].get("protocol") or "ipmi") != "ipmi":
        access["port"] = IPMI_PORT
    return access, systems.secret_of(conn, system_id, "bmc")


def parse_info(text):
    """Ausgabe von ``ipmitool sol info`` -> {"enabled": bool, "rate": «115.2», "privilege": «OPERATOR»}."""
    pairs = ipmi.parse_pairs(text)
    rate = pairs.get("Non-Volatile Bit Rate (kbps)") or pairs.get("Volatile Bit Rate (kbps)") or ""
    return {"enabled": pairs.get("Enabled", "").lower() == "true", "rate": rate if rate[:1].isdigit() else "",
            "privilege": pairs.get("Privilege Level", "")}


def open(system_id, user, force=False):         # noqa: A001 (heisst wie das, was es tut)
    """Öffnet die Konsole eines Systems – oder gibt die laufende zurück. Wirft ``ConsoleError``.

    Vorher fragt Maschinist den BMC, wie seine Konsole eingestellt ist. Das zeigt zugleich, ob die Anmeldung über
    IPMI gelingt – und wenn nicht, warum. ``force`` trennt zuerst eine Sitzung, die am BMC noch offen ist.
    """
    current = live(system_id)
    if current:
        return current
    if not ipmi.binary():
        raise ConsoleError("con.err_tool")
    with db.get() as conn:
        row = systems.system(conn, system_id)
        if not row:
            raise ConsoleError("con.err_no_access")
        access, secret = _access(conn, system_id)
    try:        # ausführlich (-v), weil ipmitool nur so sagt, woran eine Sitzung scheitert; nie mehr als -v
        found = parse_info(ipmi.run(access, secret, ["-v", "sol", "info"], timeout=40))
    except ipmi.IpmiError as exc:
        raise ConsoleError("con.err_info", str(exc), exc.cause)
    with _guard:
        _info[system_id] = found
    if not found["enabled"]:
        raise ConsoleError("con.err_disabled")
    if force:
        try:
            ipmi.run(access, secret, ["sol", "deactivate"], timeout=30)
        except ipmi.IpmiError:
            pass                # es war keine offen – auch gut
    argv = ipmi.command_line(access, ["-e", ESCAPE, "sol", "activate"])
    session = Session(system_id, row["name"], argv, ipmi._env(secret), user)
    with _guard:
        current = _sessions.get(system_id)
        if current and not current.closed:      # jemand anders war im selben Augenblick schneller
            return current
        _sessions[system_id] = session.start()
    return session


def _release(system_id):
    """Sagt dem BMC, dass die Konsole frei ist. ipmitool kann das beim Beenden nicht selbst tun; ohne diesen Schritt
    hielte der BMC die Sitzung noch eine Weile für belegt."""
    try:
        with db.get() as conn:
            access, secret = _access(conn, system_id)
        ipmi.run(access, secret, ["sol", "deactivate"], timeout=30)
    except (ConsoleError, ipmi.IpmiError):
        pass


def close(system_id, by=""):
    """Trennt die Konsole eines Systems. Gibt zurück, ob eine lief."""
    session = live(system_id)
    if not session or not session.stop(by):
        return False
    tasks.spawn(_release, system_id)
    return True


def forget(system_id):
    """Das System oder sein Zugang ist weg: Die Konsole endet, und was von ihr gemerkt war, verschwindet."""
    session = get(system_id)
    if session:
        session.stop()
    with _guard:
        _sessions.pop(system_id, None)
        _info.pop(system_id, None)


def sweep(now=None):
    """Räumt auf: Eine Konsole, der lange niemand zusieht, wird getrennt – sonst bliebe sie am BMC belegt, und eine
    angemeldete Sitzung stünde offen. Beendete verschwinden nach derselben Zeit. Gibt die getrennten Systeme zurück."""
    now = now or time.time()
    with _guard:
        sessions = list(_sessions.values())
    closed = []
    for session in sessions:
        if session.closed:
            if now - (session.ended_at or now) > IDLE:
                with _guard:
                    if _sessions.get(session.system_id) is session:
                        del _sessions[session.system_id]
        elif session.unwatched(now) > IDLE and close(session.system_id, by="idle"):
            closed.append(session.system_id)
    return closed


def close_all():
    """Beim Beenden des Programms: Keine Konsole bleibt offen."""
    with _guard:
        sessions = list(_sessions.values())
    for session in sessions:
        if session.stop(by="shutdown"):
            _release(session.system_id)


@tasks.every(30, "konsolen")
def tick():
    from . import audit            # hier, weil das Protokoll die Konsole nicht kennen muss
    for system_id in sweep():
        with db.get() as conn:
            audit.record(conn, "console_close", who="", system=systems.system(conn, system_id), detail="idle")
