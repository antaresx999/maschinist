"""Updates für Linux: Paketlisten neu laden, Updates einspielen, den Server neu starten.

Das alles ändert etwas am Server. Es geht nur, wenn der Server es eigens freigegeben hat: Neben ``maschinist-lesen``
liegt dort dann das Programm ``maschinist-pflegen`` (app/static/maschinist-pflegen.sh), das als root läuft und nur
diese Aufträge kennt.

Ein Update läuft auf dem Server als eigener Dienst und zu Ende, auch wenn die Verbindung abbricht – etwa weil das
Update den SSH-Dienst selbst erneuert. Maschinist stösst es an und fragt dann alle paar Sekunden nach Stand und
Ausgabe; die Ausgabe steht im Auftrag und läuft im Browser mit.
"""
import hashlib
import time
from pathlib import Path

from . import config, db, hosts, i18n, ssh, systems, tasks

KIND = "linux_update"
MODES = ("alles", "sicherheit", "voll", "aufraeumen")   # «voll»: auch was apt sonst zurückhält (dist-upgrade); «aufraeumen»: nur das
POLL = 3                    # Sekunden zwischen zwei Nachfragen nach dem Stand
PATIENCE = 900              # so lange darf der Server beim Nachfragen stumm bleiben (er erneuert vielleicht gerade SSH)
LONGEST = 4 * 3600          # länger verfolgt Maschinist einen Lauf nicht


class NotPossible(RuntimeError):
    """Dieses System hat keinen Zugang über SSH (mehr)."""


def script_hash():
    """SHA-256 von ``maschinist-pflegen`` – zum Vergleich auf dem Server, bevor es dort als root laufen darf."""
    return hashlib.sha256((Path(__file__).parent / "static" / "maschinist-pflegen.sh").read_bytes()).hexdigest()


def parse_reply(text, verb):
    """Antwort von ``maschinist-pflegen`` -> (Angaben, Ausgabe). Die Angaben sind Zeilen «name=wert»; nach «[ausgabe]»
    folgt die Ausgabe des Programms, wie sie ist, bis zum abschliessenden «[ende]»."""
    head, sep, rest = (text or "").partition("\n")
    found = hosts.HEAD.fullmatch(head.strip())
    if not found or found.group(2) != verb or not rest.endswith("[ende]\n"):
        raise ssh.SshError("Die Antwort des Servers ist unvollständig.", "script")
    body = rest[:-len("[ende]\n")]
    fields, mark, output = body.partition("[ausgabe]\n")
    pairs = {}
    for line in fields.splitlines():
        key, eq, value = line.partition("=")
        if eq:
            pairs[key.strip()] = value.strip()
    return pairs, (output[:-1] if output.endswith("\n") else output) if mark else ""


def call(system_id, verb, arg=None, timeout=ssh.TIMEOUT, lossless=False):
    """Ein Auftrag an ``maschinist-pflegen`` auf dem Server: (Angaben, Ausgabe). Wirft ``NotPossible`` oder ``ssh.SshError``."""
    with db.get() as conn:
        access = systems.accesses(conn, system_id).get("ssh")
        if not access:
            raise NotPossible("kein Zugang")
        access["options"] = access["opts"]
        private = ssh.keypair(conn)[0]
    return parse_reply(ssh.run(access, private, verb, arg, timeout=timeout, lossless=lossless), verb)


def refresh_lists(system_id):
    """Lässt den Server seine Paketlisten neu laden und liest danach die ausstehenden Updates neu.
    Gibt (gelungen, Ausgabe von apt) zurück."""
    head, output = call(system_id, "listen", timeout=300)
    hosts.poll(system_id, force=True)
    return head.get("rueckgabe") == "0", output


def reboot(system_id):
    """Lässt den Server neu starten (in drei Sekunden). Wirft ``ssh.SshError`` – mit ``cause`` 'busy', solange dort ein
    Update läuft."""
    head, _ = call(system_id, "neustart")
    if head.get("neustart") != "geplant":
        raise ssh.SshError("Der Server hat den Neustart nicht bestätigt.", "script")
    return True


def hold(system_id, package, on):
    """Sperrt ein Paket (``apt-mark hold``) oder hebt die Sperre auf und liest danach die Updates neu.
    Gibt (gelungen, Ausgabe von apt-mark) zurück."""
    if not ssh.PACKAGE.fullmatch(package or ""):
        raise ValueError(package)
    head, output = call(system_id, "sperren" if on else "entsperren", package, timeout=60)
    hosts.poll(system_id, force=True)
    return head.get("rueckgabe") == "0", output


def restart_unit(system_id, unit):
    """Lässt einen fehlgeschlagenen Dienst auf dem Server neu starten. Gibt (gelungen, Meldung) zurück; wirft
    ``NotPossible`` oder ``ssh.SshError`` – etwa wenn der Dienst gar nicht fehlgeschlagen ist."""
    if not ssh.UNIT.fullmatch(unit or ""):
        raise ValueError(unit)
    head, output = call(system_id, "dienst", unit, timeout=120)
    ok = head.get("rueckgabe") == "0" and head.get("zustand") in ("active", "activating")
    said = (output.strip().splitlines() or [""])[-1][:300]
    return ok, said or head.get("zustand", "")


def pending(conn, system_id):
    """Der Auftrag, der für dieses System gerade wartet oder läuft – oder None."""
    row = conn.execute("SELECT id FROM jobs WHERE kind=? AND system_id=? AND state IN ('queued','running') ORDER BY id DESC LIMIT 1",
                       (KIND, system_id)).fetchone()
    return row["id"] if row else None


def start(conn, user, system, mode):
    """Stellt das Einspielen in die Warteschlange und gibt die Nummer des Auftrags zurück. Läuft für das System schon
    einer, ist es dessen Nummer: Ein Server spielt nie zweimal zugleich ein."""
    if mode not in MODES:
        raise ValueError(mode)
    return pending(conn, system["id"]) or tasks.submit(conn, KIND, title=mode, user=user, system_id=system["id"], params={"mode": mode})


def recent(conn, system_id, limit=5):
    return db.all_(conn, "SELECT id, title, state, created_at, finished_at, username, result FROM jobs WHERE kind=? AND system_id=? "
                         "ORDER BY id DESC LIMIT ?", (KIND, system_id, limit))


def _t(key, **kw):
    return i18n.translate(config.DEFAULT_LANG, key, **kw)


@tasks.handler(KIND)
def _job(job, write):
    """Stösst den Lauf auf dem Server an und verfolgt ihn, bis er fertig ist."""
    system_id, mode = job["system_id"], job["params"].get("mode")
    if system_id is None or mode not in MODES:
        raise tasks.Failed(_t("upd.err_gone"))
    try:
        head, _ = call(system_id, "einspielen", mode)
    except NotPossible:
        raise tasks.Failed(_t("upd.err_gone"))
    except ssh.SshError as exc:
        raise tasks.Failed(_t("upd.err_locked") if exc.cause == "locked" else str(exc))
    run = head.get("auftrag") or ""
    write(_t("upd.job_started", run=run) if head.get("neu") == "1" else _t("upd.job_joined", run=run))
    code = follow(run, lambda offset: call(system_id, "stand", offset, timeout=60, lossless=True), write)
    try:
        hosts.poll(system_id, force=True)             # was jetzt noch aussteht und ob ein Neustart nötig ist
    except Exception:                                 # der Lauf selbst ist fertig; das Nachlesen holt die nächste Abfrage nach
        pass
    if code != "0":
        raise tasks.Failed(_t("upd.err_code", code=code))
    with db.get() as conn:
        entry = hosts.state(conn, system_id)
    return _t("upd.done_reboot") if entry and entry["read"] and entry["data"]["os"]["reboot"] else _t("upd.done")


def follow(run, ask, write):
    """Verfolgt einen Lauf auf dem Server, bis er fertig ist, und gibt seine Rückgabe zurück (als Text; «abgebrochen»,
    wenn er weder fertig ist noch läuft). ``ask(stelle)`` fragt nach Stand und Ausgabe ab dieser Stelle und gibt
    (Angaben, Ausgabe) zurück; ``write`` schreibt ganze Zeilen ins Protokoll. Wirft ``tasks.Failed``."""
    offset, held, silent_since, began, code = 0, "", None, time.time(), None
    while code is None:
        time.sleep(POLL)
        if time.time() - began > LONGEST:
            raise tasks.Failed(_t("upd.err_long"))
        try:
            head, output = ask(offset)
        except NotPossible:
            raise tasks.Failed(_t("upd.err_gone"))
        except ssh.SshError as exc:
            # Der Lauf läuft auf dem Server weiter. Vielleicht erneuert er gerade den SSH-Dienst: Geduld.
            if exc.cause in ("auth", "hostkey", "locked"):
                raise tasks.Failed(str(exc))
            silent_since = silent_since or time.time()
            if time.time() - silent_since > PATIENCE:
                raise tasks.Failed(_t("upd.err_silent", reason=str(exc)))
            continue
        silent_since = None
        if head.get("auftrag") != run:
            raise tasks.Failed(_t("upd.err_other"))
        offset = int(head.get("bis") or offset)
        held += output
        lines, _, held = held.rpartition("\n")        # nur ganze Zeilen ins Protokoll; der Rest wartet auf seine Fortsetzung
        if lines:
            write(ssh.whole(lines))
        if head.get("laeuft") == "0" and offset >= int(head.get("gesamt") or 0):
            code = head.get("rueckgabe") or "?"
    if held:
        write(ssh.whole(held))
    return code
