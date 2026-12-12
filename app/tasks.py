"""Zeitgeber und Aufträge: die Hintergrundarbeit des Dienstes.

Zwei Dinge laufen neben den Seiten her:

- **Wiederkehrendes** (``every``): eine Funktion, die alle so viele Sekunden läuft – etwa die Prüfung, ob die
  tägliche Sicherung fällig ist.
- **Aufträge** (``submit``): Arbeit, die länger dauert als eine Anfrage. Ein Auftrag ist eine Zeile der Tabelle
  ``jobs``; so übersteht sein Stand einen Neustart. Was beim Neustart mitten in der Arbeit war, gilt als
  unterbrochen und wird nicht von selbst wiederholt.

Alles läuft im einen Prozess des Dienstes (uvicorn mit einem Arbeiter). In den Tests steht der Zeitgeber still;
was er täte, rufen die Tests selbst auf (``run_due``, ``run_job``).
"""
import json
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import db

log = logging.getLogger("maschinist.tasks")

WORKERS = 8
PERIODIC = []          # {"name", "seconds", "func", "next"}
HANDLERS = {}          # Art des Auftrags -> Funktion(job, write) -> Ergebnis als Text


class Failed(RuntimeError):
    """Ein Auftrag ist gescheitert; der Text nennt den Grund."""


def every(seconds, name):
    """Trägt eine Funktion ein, die alle ``seconds`` Sekunden läuft (zum ersten Mal eine Periode nach dem Start)."""
    def register(func):
        PERIODIC.append({"name": name, "seconds": seconds, "func": func, "next": 0.0})
        return func
    return register


def handler(kind):
    """Trägt die Funktion ein, die Aufträge dieser Art ausführt: ``func(job, write)``. ``write(zeile)`` schreibt ins
    Protokoll des Auftrags; der Rückgabewert ist das Ergebnis; ``Failed`` (oder jede andere Ausnahme) lässt ihn scheitern."""
    def register(func):
        HANDLERS[kind] = func
        return func
    return register


# --------------------------------------------------------------------------- #
# Aufträge
# --------------------------------------------------------------------------- #

def submit(conn, kind, title="", user=None, system_id=None, params=None):
    """Stellt einen Auftrag in die Warteschlange und gibt seine Nummer zurück."""
    if kind not in HANDLERS:
        raise ValueError("Unbekannte Art von Auftrag: {}".format(kind))
    job_id = conn.execute(
        "INSERT INTO jobs (kind, title, system_id, params, user_id, username) VALUES (?,?,?,?,?,?)",
        (kind, title[:200], system_id, json.dumps(params or {}), user["id"] if user else None,
         user["username"] if user else "")).lastrowid
    _wake.set()
    return job_id


def nudge(name, delay=2.0):
    """Zieht eine wiederkehrende Aufgabe vor: Sie läuft in ``delay`` Sekunden statt erst nach ihrer Periode.
    Die kurze Frist lässt dem Aufrufer Zeit, seine Änderung an der Datenbank abzuschliessen."""
    soon = time.monotonic() + delay
    for task in PERIODIC:
        if task["name"] == name and task["next"] > soon:
            task["next"] = soon


def pending(conn, kind):
    """Wartet oder läuft schon ein Auftrag dieser Art?"""
    return bool(conn.execute("SELECT 1 FROM jobs WHERE kind=? AND state IN ('queued','running')", (kind,)).fetchone())


def _append(job_id, line):
    with db.get() as conn:
        conn.execute("UPDATE jobs SET log = log || ? WHERE id=?", (str(line).rstrip("\n") + "\n", job_id))


def run_job(job_id):
    """Führt einen wartenden Auftrag aus. Gibt den Zustand danach zurück (oder None, wenn er nicht mehr wartet)."""
    with db.get() as conn:
        taken = conn.execute("UPDATE jobs SET state='running', started_at=datetime('now') WHERE id=? AND state='queued'",
                             (job_id,)).rowcount
        job = db.one(conn, "SELECT * FROM jobs WHERE id=?", (job_id,)) if taken else None
    if not job:
        return None
    job["params"] = json.loads(job["params"] or "{}")
    try:
        func = HANDLERS[job["kind"]]
        result, state = func(job, lambda line: _append(job_id, line)), "done"
    except Exception as exc:        # ein Auftrag darf scheitern, der Dienst nicht
        if not isinstance(exc, Failed):
            log.exception("Auftrag %s (%s) ist gescheitert", job_id, job["kind"])
        result, state = str(exc) or exc.__class__.__name__, "failed"
    with db.get() as conn:
        conn.execute("UPDATE jobs SET state=?, finished_at=datetime('now'), result=? WHERE id=?",
                     (state, str(result or "")[:2000], job_id))
    return state


def recover():
    """Nach einem Neustart: Was mitten in der Arbeit war, ist unterbrochen."""
    with db.get() as conn:
        return conn.execute("UPDATE jobs SET state='interrupted', finished_at=datetime('now') WHERE state='running'").rowcount


def jobs(conn, limit=100):
    return db.all_(conn, "SELECT j.*, s.name AS system_name FROM jobs j LEFT JOIN systems s ON s.id=j.system_id "
                         "ORDER BY j.id DESC LIMIT ?", (limit,))


def job(conn, job_id):
    return db.one(conn, "SELECT j.*, s.name AS system_name FROM jobs j LEFT JOIN systems s ON s.id=j.system_id WHERE j.id=?",
                  (job_id,))


# --------------------------------------------------------------------------- #
# Zeitgeber
# --------------------------------------------------------------------------- #

def run_due(now=None):
    """Lässt laufen, was an Wiederkehrendem fällig ist. Gibt die Namen zurück."""
    now = time.monotonic() if now is None else now
    ran = []
    for task in PERIODIC:
        if now >= task["next"]:
            task["next"] = now + task["seconds"]
            try:
                task["func"]()
            except Exception:       # eine misslungene Runde darf die anderen nicht aufhalten
                log.exception("Wiederkehrende Aufgabe «%s» ist gescheitert", task["name"])
            ran.append(task["name"])
    return ran


_stop = threading.Event()
_wake = threading.Event()
_thread = None
_pool = None


def _loop():
    busy = set()
    while not _stop.is_set():
        try:
            run_due()
            with db.get() as conn:
                waiting = [r[0] for r in conn.execute("SELECT id FROM jobs WHERE state='queued' ORDER BY id")]
            for job_id in waiting:
                if job_id not in busy and len(busy) < WORKERS:
                    busy.add(job_id)
                    _pool.submit(run_job, job_id).add_done_callback(lambda _f, j=job_id: busy.discard(j))
        except Exception:
            log.exception("Zeitgeber")
        _wake.wait(1.0)
        _wake.clear()


def spawn(func, *args):
    """Lässt eine Funktion neben dem Zeitgeber laufen, damit eine langsame Abfrage ihn nicht aufhält.
    Steht der Zeitgeber (in den Tests), läuft sie gleich hier."""
    def safe():
        try:
            func(*args)
        except Exception:
            log.exception("Hintergrundarbeit %s ist gescheitert", getattr(func, "__name__", func))
    if _pool:
        _pool.submit(safe)
    else:
        safe()


def start():
    global _thread, _pool
    if _thread:
        return
    recover()
    now = time.monotonic()
    for task in PERIODIC:
        task["next"] = now + task["seconds"]
    _stop.clear()
    _pool = ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="auftrag")
    _thread = threading.Thread(target=_loop, name="zeitgeber", daemon=True)
    _thread.start()


def stop():
    global _thread, _pool
    _stop.set()
    _wake.set()
    if _thread:
        _thread.join(timeout=5)
    if _pool:
        _pool.shutdown(wait=False)
    _thread = _pool = None


def running():
    return bool(_thread)
