"""Update-Pläne: mehrere Server in fester Reihenfolge aktualisieren – auf Knopfdruck oder nach Zeitplan.

Ein Plan nennt Server in einer Reihenfolge, was eingespielt wird, und wahlweise einen Zeitplan: Wochentage, eine
Uhrzeit und ein Wartungsfenster. Ein Lauf des Plans ist ein Auftrag; er nimmt die Server einen nach dem anderen und
lässt je Server dasselbe laufen wie das Einspielen von Hand (``updates``), mit eigenem Auftrag und eigener Ausgabe.

- Scheitert ein Server, hält der Plan an – ausser der Plan sagt, er solle weitermachen.
- Nach dem Ende des Wartungsfensters beginnt er keinen weiteren Server; ein laufendes Update läuft zu Ende.
- Neu gestartet wird nur, wenn der Plan es erlaubt und der Server es nach dem Update verlangt. Dann wartet der Plan,
  bis der Server wieder antwortet, bevor der nächste drankommt.
- Auf Wunsch aktualisiert der Plan danach die Anwendungen des Servers: Jede, die eine Aktion dafür nennt, läuft der
  Reihe nach; der Plan wartet, bis ihr Dienst wieder läuft und ihre Adresse antwortet. Erst dann kommt der nächste Server.

Die Uhrzeit des Zeitplans ist die Zeit des Rechners, auf dem Maschinist läuft.
"""
import json
import re
import sqlite3
import time
from datetime import datetime, timedelta
from datetime import time as clock

from . import appfiles, apps, audit, config, db, hosts, i18n, notify, ssh, tasks, updates

KIND = "update_plan"
MODES = ("alles", "sicherheit", "voll")
NOTIFY = ("nie", "fehler", "immer")
WINDOW = (15, 1440)             # Länge des Wartungsfensters in Minuten
REBOOT_GRACE = 20               # Sekunden, bis der Server nach dem Auftrag zum Neustart wirklich weg ist
REBOOT_POLL = 10                # Sekunden zwischen zwei Blicken, ob er wieder da ist
REBOOT_PATIENCE = 900           # so lange wartet der Plan auf ihn
MAINTENANCE = 20                # Minuten, die ein Server beim Neustart als «in Wartung» gilt
WAIT = 2                        # Sekunden zwischen zwei Blicken auf einen Auftrag, den der Zeitgeber ausführt
APP_MAINTENANCE = 60            # Minuten, die ein Server höchstens als «in Wartung» gilt, während seine Anwendungen aktualisiert werden
APP_PATIENCE = 300              # so lange wartet der Plan, bis eine Anwendung nach ihrem Update wieder in Ordnung ist
APP_POLL = 10                   # Sekunden zwischen zwei Blicken darauf


class Invalid(ValueError):
    """Eine Eingabe stimmt nicht; der Text ist der Schlüssel der Meldung."""


def _t(key, **kw):
    return i18n.translate(config.DEFAULT_LANG, key, **kw)


def _shape(row, names):
    row["systems"] = [i for i in json.loads(row["systems"] or "[]") if i in names]      # gelöschte Systeme fallen heraus
    row["system_names"] = [names[i] for i in row["systems"]]
    row["days"] = sorted({int(d) for d in row["days"].split(",") if d.strip().isdigit() and 0 <= int(d) <= 6})
    return row


def _names(conn):
    return {r["id"]: r["name"] for r in conn.execute("SELECT s.id, s.name FROM systems s JOIN accesses a ON a.system_id=s.id AND a.kind='ssh'")}


def plans(conn):
    names = _names(conn)
    return [_shape(row, names) for row in db.all_(conn, "SELECT * FROM update_plans ORDER BY name COLLATE NOCASE")]


def plan(conn, plan_id):
    row = db.one(conn, "SELECT * FROM update_plans WHERE id=?", (plan_id,))
    return _shape(row, _names(conn)) if row else None


def due(entry, now):
    """Der Beginn des Wartungsfensters, in dem ``now`` liegt – oder None. Ein Fenster kann über Mitternacht reichen."""
    if not entry["scheduled"] or not entry["days"] or not re.fullmatch(r"\d\d:\d\d", entry["start_at"] or ""):
        return None
    hour, minute = int(entry["start_at"][:2]), int(entry["start_at"][3:])
    for day in (now.date(), now.date() - timedelta(days=1)):
        begin = datetime.combine(day, clock(hour, minute))
        if day.weekday() in entry["days"] and begin <= now < begin + timedelta(minutes=entry["window_min"]):
            return begin
    return None


def next_run(entry, now=None):
    """Wann der Plan das nächste Mal von selbst beginnt – oder None."""
    now = now or datetime.now()
    if not entry["scheduled"] or not entry["days"] or not re.fullmatch(r"\d\d:\d\d", entry["start_at"] or ""):
        return None
    hour, minute = int(entry["start_at"][:2]), int(entry["start_at"][3:])
    for offset in range(8):
        begin = datetime.combine(now.date() + timedelta(days=offset), clock(hour, minute))
        if begin.weekday() in entry["days"] and begin > now:
            return begin
    return None


def _slot(begin):
    return begin.strftime("%Y-%m-%d %H:%M")


def save(conn, plan_id, form):
    """Legt einen Plan an (``plan_id`` None) oder ändert ihn; gibt seine Nummer zurück. Die Reihenfolge der Server steht
    im Formular als Zahl je Server (``pos_<Nummer>``); ein Server ohne Zahl gehört nicht dazu."""
    name = " ".join(str(form.get("name") or "").split())
    if not name or len(name) > 60:
        raise Invalid("plan.err_name")
    mode = form.get("mode")
    if mode not in MODES:
        raise Invalid("plan.err_mode")
    names, chosen = _names(conn), []
    for system_id, system_name in names.items():
        text = str(form.get("pos_{}".format(system_id)) or "").strip()
        if not text:
            continue
        if not text.isdigit() or not 1 <= int(text) <= 999:
            raise Invalid("plan.err_position")
        chosen.append((int(text), system_name.casefold(), system_id))
    if not chosen:
        raise Invalid("plan.err_servers")
    order = [system_id for _, _, system_id in sorted(chosen)]
    days = sorted(d for d in range(7) if form.get("day_{}".format(d)) == "1")
    start = str(form.get("start_at") or "").strip()[:5]
    scheduled = form.get("scheduled") == "1"
    if start and not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", start):
        raise Invalid("plan.err_schedule")
    if scheduled and (not days or not start):
        raise Invalid("plan.err_schedule")
    window = str(form.get("window_min") or "").strip() or "120"
    if not window.isdigit() or not WINDOW[0] <= int(window) <= WINDOW[1]:
        raise Invalid("plan.err_window")
    notice = form.get("notify") if form.get("notify") in NOTIFY else "fehler"
    values = (name, mode, json.dumps(order), 1 if form.get("reboot") == "1" else 0, 1 if form.get("keep_going") == "1" else 0,
              notice, 1 if scheduled else 0, ",".join(str(d) for d in days), start, int(window), 1 if form.get("apps") == "1" else 0)
    try:
        if plan_id is None:
            plan_id = conn.execute("INSERT INTO update_plans (name, mode, systems, reboot, keep_going, notify, scheduled, days, start_at, "
                                   "window_min, apps) VALUES (?,?,?,?,?,?,?,?,?,?,?)", values).lastrowid
        else:
            conn.execute("UPDATE update_plans SET name=?, mode=?, systems=?, reboot=?, keep_going=?, notify=?, scheduled=?, days=?, "
                         "start_at=?, window_min=?, apps=? WHERE id=?", values + (plan_id,))
    except sqlite3.IntegrityError:
        raise Invalid("plan.err_duplicate")
    # Liegt «jetzt» schon im Fenster, gilt es als erledigt: Ein eben gespeicherter Plan beginnt nicht von selbst sofort.
    begin = due(plan(conn, plan_id), datetime.now())
    conn.execute("UPDATE update_plans SET last_slot=? WHERE id=?", (_slot(begin) if begin else "", plan_id))
    return plan_id


def delete(conn, plan_id):
    conn.execute("DELETE FROM update_plans WHERE id=?", (plan_id,))


def _jobs(conn, plan_id, states=None, limit=200):
    rows = db.all_(conn, "SELECT id, title, state, created_at, started_at, finished_at, username, result, params FROM jobs WHERE kind=? "
                         "ORDER BY id DESC LIMIT ?", (KIND, limit))
    return [r for r in rows if json.loads(r["params"] or "{}").get("plan_id") == plan_id and (not states or r["state"] in states)]


def running(conn, plan_id):
    """Der Lauf dieses Plans, der gerade wartet oder läuft – oder None."""
    found = _jobs(conn, plan_id, ("queued", "running"))
    return found[0]["id"] if found else None


def recent(conn, plan_id, limit=5):
    return _jobs(conn, plan_id)[:limit]


def start(conn, entry, user=None, until=None):
    """Stellt einen Lauf des Plans in die Warteschlange und gibt die Nummer des Auftrags zurück. Läuft der Plan schon,
    ist es dessen Nummer. ``until``: das Ende des Wartungsfensters als Zeitpunkt (Sekunden) – oder None."""
    return running(conn, entry["id"]) or tasks.submit(conn, KIND, title=entry["name"], user=user, params={
        "plan_id": entry["id"], "name": entry["name"], "mode": entry["mode"], "systems": entry["systems"], "reboot": bool(entry["reboot"]),
        "keep_going": bool(entry["keep_going"]), "notify": entry["notify"], "until": until, "apps": bool(entry["apps"])})


@tasks.every(30, "update-plaene")
def tick(now=None):
    """Beginnt die Pläne, deren Wartungsfenster gerade offen ist – jeden je Fenster einmal."""
    now = now or datetime.now()
    started = []
    with db.get() as conn:
        for entry in plans(conn):
            begin = due(entry, now)
            if not begin or entry["last_slot"] == _slot(begin):
                continue
            conn.execute("UPDATE update_plans SET last_slot=? WHERE id=?", (_slot(begin), entry["id"]))
            if not entry["systems"] or running(conn, entry["id"]):
                continue
            left = (begin + timedelta(minutes=entry["window_min"]) - now).total_seconds()
            started.append(start(conn, entry, until=time.time() + left))
            audit.record(conn, "plan_run", who=_t("plan.who", name=entry["name"]), detail=_t("plan.by_schedule"))
    return started


# --------------------------------------------------------------------------- #
# Der Lauf
# --------------------------------------------------------------------------- #

def _await_job(job_id):
    """Führt den Auftrag aus und gibt (Zustand, Ergebnis) zurück. Hat ihn der Zeitgeber schon an sich genommen, wartet
    der Plan, bis er fertig ist."""
    tasks.run_job(job_id)
    began = time.time()
    while True:
        with db.get() as conn:
            row = conn.execute("SELECT state, result FROM jobs WHERE id=?", (job_id,)).fetchone()
        if not row:
            return "failed", ""
        if row["state"] not in ("queued", "running"):
            return row["state"], row["result"]
        if time.time() - began > updates.LONGEST + 600:
            return "failed", _t("upd.err_long")
        time.sleep(WAIT)


def _await_return(system_id, sent):
    """Wartet, bis der Server nach dem Neustart wieder antwortet – erkennbar an seiner kurzen Laufzeit."""
    deadline = time.time() + REBOOT_PATIENCE
    time.sleep(REBOOT_GRACE)
    while time.time() < deadline:
        try:
            hosts.poll(system_id, force=True)
        except Exception:               # die nächste Runde fragt wieder
            pass
        with db.get() as conn:
            entry = hosts.state(conn, system_id)
        if entry and entry["ok"] and entry["read"] and (entry["data"]["os"].get("uptime") or 10 ** 9) < time.time() - sent + 120:
            return True
        time.sleep(REBOOT_POLL)
    return False


def _await_health(app_id, system_id):
    """Wartet, bis die Anwendung nach ihrem Update wieder in Ordnung ist: Ihr Dienst läuft, ihre Adresse antwortet."""
    deadline = time.time() + APP_PATIENCE
    while True:
        try:
            apps.poll_system(system_id)
        except Exception:               # die nächste Runde fragt wieder
            pass
        with db.get() as conn:
            entry = apps.get(conn, app_id)
        if entry and entry["level"] in ("ok", "warning"):
            return True
        if time.time() >= deadline:
            return False
        time.sleep(APP_POLL)


def _apps(system_id, params, runner, write):
    """Die Anwendungen eines Servers aktualisieren – jede, die eine Aktion dafür nennt, der Reihe nach. Gibt None
    zurück, wenn es gelang, sonst den Grund. Solange gilt der Server als in Wartung: Dass ein Dienst während seines
    Updates steht, ist keine Störung."""
    with db.get() as conn:
        todo = [a for a in apps.overview(conn) if a["system_id"] == system_id and a["update_action"]]
        host = hosts.state(conn, system_id)
        before = conn.execute("SELECT maintenance_until FROM systems WHERE id=?", (system_id,)).fetchone()
    if not todo:
        return None
    if not host or not host["can_long"]:
        return _t("plan.err_app_old")
    with db.get() as conn:
        conn.execute("UPDATE systems SET maintenance_until=datetime('now', ?) WHERE id=? AND (maintenance_until IS NULL OR "
                     "maintenance_until < datetime('now', ?))", ("+{} minutes".format(APP_MAINTENANCE), system_id, "+{} minutes".format(APP_MAINTENANCE)))
    problem = None
    try:
        for entry in todo:
            with db.get() as conn:
                row = next((a for a in apps.actions(conn, entry["id"]) if a["name"] == entry["update_action"]), None)
                job_id = appfiles.start_run(conn, runner, entry, row) if row else None
            if not job_id:
                problem = _t("plan.err_app", name=entry["name"], reason=_t("upd.err_gone"))
                break
            state, result = _await_job(job_id)
            write(_t("plan.log_app", name=entry["name"], job=job_id, result=result or state))
            if state != "done":
                problem = _t("plan.err_app", name=entry["name"], reason=result or state)
                break
            if not _await_health(entry["id"], system_id):
                problem = _t("plan.err_app_down", name=entry["name"])
                break
            write(_t("plan.log_app_up", name=entry["name"]))
    finally:                            # die Wartung endet, wie sie vorher stand – eine Störung danach wird wieder gemeldet
        with db.get() as conn:
            conn.execute("UPDATE systems SET maintenance_until=? WHERE id=?", (before[0] if before else None, system_id))
    return problem


def _one(system_id, params, runner, write):
    """Ein Server des Plans: das Betriebssystem und, wenn der Plan es verlangt, danach seine Anwendungen. Gibt None
    zurück, wenn es gelang, sonst den Grund."""
    problem = _os(system_id, params, runner, write)
    if problem or not params.get("apps"):
        return problem
    return _apps(system_id, params, runner, write)


def _os(system_id, params, runner, write):
    """Das Betriebssystem eines Servers: einspielen und, wenn erlaubt und nötig, neu starten. Gibt None zurück, wenn es
    gelang, sonst den Grund."""
    mode = params["mode"]
    with db.get() as conn:
        entry = hosts.state(conn, system_id)
    if not entry:
        return _t("upd.err_gone")
    if not entry["can_update"]:
        return _t("plan.err_locked")
    if mode == "voll" and not entry["can_full"]:
        return _t("plan.err_full")
    system = {"id": entry["id"], "name": entry["name"]}
    with db.get() as conn:
        job_id = updates.start(conn, runner, system, mode)
        audit.record(conn, "host_update", who=runner if runner.get("id") else runner["username"], system=system,
                     detail="{} · {}".format(mode, _t("plan.who", name=params["name"])))
    state, result = _await_job(job_id)
    write(_t("plan.log_run", job=job_id, result=result or state))
    if state != "done":
        return result or state
    with db.get() as conn:
        entry = hosts.state(conn, system_id)
    if not params.get("reboot") or not entry or not entry["read"] or not entry["data"]["os"].get("reboot"):
        return None
    # Der Server verlangt einen Neustart, und der Plan erlaubt ihn. Solange gilt er als in Wartung: keine Störungsmeldungen.
    with db.get() as conn:
        conn.execute("UPDATE systems SET maintenance_until=datetime('now', ?) WHERE id=? AND (maintenance_until IS NULL OR "
                     "maintenance_until < datetime('now', ?))", ("+{} minutes".format(MAINTENANCE), system_id, "+{} minutes".format(MAINTENANCE)))
    try:
        updates.reboot(system_id)
        problem = ""
    except (updates.NotPossible, ssh.SshError) as exc:
        problem = str(exc) or exc.__class__.__name__
    with db.get() as conn:
        audit.record(conn, "host_reboot", who=runner if runner.get("id") else runner["username"], system=system, ok=not problem,
                     detail="{}{}".format(_t("plan.who", name=params["name"]), ": " + problem if problem else ""))
    if problem:
        return _t("plan.err_reboot", reason=problem)
    write(_t("plan.log_reboot", name=entry["name"]))
    if not _await_return(system_id, time.time()):
        return _t("plan.err_no_return")
    write(_t("plan.log_back", name=entry["name"]))
    return None


@tasks.handler(KIND)
def _job(job, write):
    params = job["params"]
    ids = list(params.get("systems") or [])
    if params.get("mode") not in MODES or not ids:
        raise tasks.Failed(_t("plan.err_servers"))
    label = _t("plan.who", name=params.get("name", ""))
    # Wer den Lauf ausgelöst hat, steht bei jedem Auftrag und im Protokoll – beim Zeitplan der Plan selbst.
    runner = {"id": job["user_id"], "username": job["username"]} if job["user_id"] else {"id": None, "username": label}
    with db.get() as conn:
        names = {r["id"]: r["name"] for r in conn.execute("SELECT id, name FROM systems")}
    done, failed, skipped, halted = [], [], [], False
    for position, system_id in enumerate(ids, 1):
        name = names.get(system_id, "#{}".format(system_id))
        if halted:
            skipped.append(name)
            write(_t("plan.log_skipped", name=name))
            continue
        if params.get("until") and time.time() >= params["until"]:
            halted = True
            skipped.append(name)
            write(_t("plan.log_window", name=name))
            continue
        write(_t("plan.log_server", pos=position, n=len(ids), name=name))
        try:
            problem = _one(system_id, params, runner, write)
        except Exception as exc:        # ein Server darf scheitern, der Plan weiss dann, woran
            problem = str(exc) or exc.__class__.__name__
        if problem:
            failed.append(name)
            write(_t("plan.log_failed", name=name, reason=problem))
            halted = not params.get("keep_going")
        else:
            done.append(name)
    parts = [_t("plan.sum_done", done=len(done), n=len(ids))]
    if failed:
        parts.append(_t("plan.sum_failed", names=", ".join(failed)))
    if skipped:
        parts.append(_t("plan.sum_skipped", names=", ".join(skipped)))
    summary = "; ".join(parts) + "."
    bad = bool(failed or skipped)
    if params.get("notify") == "immer" or (params.get("notify") == "fehler" and bad):
        title = "[{}] {}".format(config.SITE_NAME, _t("plan.msg_failed" if bad else "plan.msg_ok", name=params.get("name", "")))
        sent, errors = notify.announce(title, summary, failed=bad)
        if sent:
            write(_t("plan.log_notified", n=sent))
        for error in errors:
            write(_t("plan.log_notify_failed", reason=error))
    if bad:
        raise tasks.Failed(summary)
    return summary
