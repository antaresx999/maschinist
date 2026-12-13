"""Modul Systeme: Stand der Server über SSH – lesen."""
import time

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from . import audit, charts, db, heal, hosts, metrics, modules, nas, ssh, tasks, updates, watch
from .security import require_csrf
from .web import client_ip, flash, render, require_module, tr

router = APIRouter(prefix="/systeme")
FIXED = ("load", "cpu", "mem", "swap")       # Messwerte, die jeder Server hat – in dieser Reihenfolge in der Auswahl


def size(kib):
    """1536 -> «1.5 MiB»: Grössen kommen vom Server in KiB."""
    if kib is None:
        return "–"
    value, units = float(kib), ["KiB", "MiB", "GiB", "TiB", "PiB"]
    while value >= 1024 and len(units) > 1:
        value /= 1024
        units.pop(0)
    return "{:.0f} {}".format(value, units[0]) if value >= 100 or units[0] == "KiB" else "{:.1f} {}".format(value, units[0])


def duration(seconds):
    """Laufzeit in Tagen, Stunden und Minuten: (Tage, Stunden, Minuten)."""
    seconds = max(int(seconds or 0), 0)
    return seconds // 86400, seconds % 86400 // 3600, seconds % 3600 // 60


def known_metrics(conn, system_id):
    names = [m[len(hosts.PREFIX):] for m in metrics.metrics(conn, system_id) if m.startswith(hosts.PREFIX)]
    return [n for n in FIXED if n in names] + sorted(n for n in names if n.startswith("disk:"))


@router.get("")
def overview(request: Request):
    require_module(request, "systeme")
    with db.get() as conn:
        entries, devices, limits = hosts.overview(conn), nas.overview(conn), watch.limits(conn)
    return render(request, "systeme.html", {"entries": entries, "devices": devices, "size": size, "duration": duration,
                                            "DISK_WARN": limits["disk_warn"], "DISK_CRIT": limits["disk_crit"]})


@router.get("/{system_id}")
def detail(request: Request, system_id: int, wert: str = "", zeit: str = ""):
    user = require_module(request, "systeme")
    with db.get() as conn:
        entry = hosts.state(conn, system_id)
        if not entry:
            raise HTTPException(404, "error.404")
        runs, limits, healed = updates.recent(conn, system_id), watch.limits(conn), heal.recent(conn, system_id, 5)
        known = known_metrics(conn, system_id)
        metric = wert if wert in known else (known[0] if known else "")
        span = zeit if zeit in metrics.RANGES else metrics.DEFAULT_RANGE
        now = int(time.time())
        points = metrics.series(conn, system_id, hosts.PREFIX + metric, span, now) if metric else []
    marks = [(limits["disk_warn"], "warn"), (limits["disk_crit"], "crit")] if metric.startswith("disk:") else ()
    chart = charts.line(points, now - metrics.RANGES[span][0], now, marks, metric, floor=0)
    return render(request, "systeme_system.html", {
        "entry": entry, "known": known, "metric": metric, "span": span, "ranges": list(metrics.RANGES), "chart": chart,
        "n_points": len(points), "size": size, "duration": duration, "DISK_WARN": limits["disk_warn"], "DISK_CRIT": limits["disk_crit"],
        "lists_age": None if not entry["lists"] else max(int(now - entry["lists"]) // 86400, 0),
        "disks": hosts.split_disks(entry["data"].get("disks", []), limits["disk_warn"]), "runs": runs, "healed": healed, "unit_ok": ssh.UNIT.fullmatch, "HEAL_DAY": heal.PER_DAY,
        "can_write": user["rights"]["systeme"] >= modules.WRITE})


@router.post("/{system_id}")
def refresh(request: Request, system_id: int, csrf: str = Form("")):
    """«Jetzt abfragen»: liest den Server sofort, samt den ausstehenden Updates."""
    require_csrf(request, csrf)
    require_module(request, "systeme")
    with db.get() as conn:
        if not hosts.state(conn, system_id):
            raise HTTPException(404, "error.404")
    answered = hosts.poll(system_id, force=True)
    if answered is None:
        flash(request, "host.busy", "error")
    elif answered:
        flash(request, "host.refreshed")
    else:
        flash(request, "host.no_answer", "error")
    return RedirectResponse("/systeme/{}".format(system_id), status_code=303)


# --------------------------------------------------------------------------- #
# Eingriffe: Paketlisten neu laden, Updates einspielen, neu starten
# --------------------------------------------------------------------------- #

def _writer(request, system_id):
    """Benutzer mit Schreibrecht und der Stand des Systems – oder 403/404."""
    user = require_module(request, "systeme", write=True)
    with db.get() as conn:
        entry = hosts.state(conn, system_id)
    if not entry:
        raise HTTPException(404, "error.404")
    return user, entry


def _back(system_id):
    return RedirectResponse("/systeme/{}#updates".format(system_id), status_code=303)


def _why(request, exc):
    """Der Grund eines gescheiterten Eingriffs in Worten."""
    if exc.cause == "locked":
        return tr(request, "upd.err_locked")
    if exc.cause == "busy":
        return tr(request, "upd.err_busy")
    return "{} {}".format(tr(request, "host.cause_" + exc.cause) if exc.cause in ("auth", "hostkey", "silent", "script") else "", exc).strip()


@router.post("/{system_id}/listen")
def lists(request: Request, system_id: int, csrf: str = Form("")):
    """«Paketlisten neu laden»: Der Server fragt seine Paketquellen, was es Neues gibt. Eingespielt wird dabei nichts."""
    require_csrf(request, csrf)
    user, entry = _writer(request, system_id)
    try:
        ok, output = updates.refresh_lists(system_id)
        detail = "" if ok else output[-300:]
    except updates.NotPossible:
        raise HTTPException(404, "error.404")
    except ssh.SshError as exc:
        ok, detail = False, _why(request, exc)
    with db.get() as conn:
        audit.record(conn, "host_lists", who=user, system={"id": entry["id"], "name": entry["name"]}, ok=ok, detail=detail, ip=client_ip(request))
    if ok:
        flash(request, "upd.lists_done")
    else:
        flash(request, "upd.failed", "error", reason=detail or "–")
    return _back(system_id)


ACTIONS = ("alles", "sicherheit", "voll", "aufraeumen", "neustart")


def _offered(entry, art):
    """Kennt der Server diesen Eingriff? Den vollständigen Lauf und das Aufräumen kennen erst neuere Fassungen seines Programms."""
    return (art in ACTIONS and entry["can_update"] and (art != "voll" or entry["can_full"])
            and (art != "aufraeumen" or entry["can_clean"]))


@router.post("/{system_id}/dienst")
def restart_service(request: Request, system_id: int, unit: str = Form(""), csrf: str = Form("")):
    """Einen fehlgeschlagenen Dienst neu starten. Der Server tut es nur, wenn der Dienst wirklich fehlgeschlagen ist."""
    require_csrf(request, csrf)
    user, entry = _writer(request, system_id)
    unit = unit.strip()
    if not entry["can_restart"] or not ssh.UNIT.fullmatch(unit):
        raise HTTPException(400, "error.400")
    try:
        ok, detail = updates.restart_unit(system_id, unit)
    except updates.NotPossible:
        raise HTTPException(404, "error.404")
    except ssh.SshError as exc:
        ok, detail = False, _why(request, exc)
    hosts.poll(system_id, force=True)
    with db.get() as conn:
        audit.record(conn, "host_service", who=user, system={"id": entry["id"], "name": entry["name"]}, ok=ok,
                     detail="{}{}".format(unit, ": " + detail if detail and not ok else ""), ip=client_ip(request))
    if ok:
        flash(request, "heal.restarted", unit=unit)
    else:
        flash(request, "upd.failed", "error", reason=detail or "–")
    return RedirectResponse("/systeme/{}#dienste".format(system_id), status_code=303)


@router.post("/{system_id}/sperre")
def hold(request: Request, system_id: int, paket: str = Form(""), an: str = Form(""), csrf: str = Form("")):
    """Ein Paket sperren – kein Lauf spielt es dann ein – oder die Sperre aufheben."""
    require_csrf(request, csrf)
    user, entry = _writer(request, system_id)
    package, on = paket.strip().lower(), an == "1"
    if not entry["can_clean"]:
        raise HTTPException(400, "error.400")
    if not ssh.PACKAGE.fullmatch(package):
        flash(request, "upd.hold_bad", "error")
        return _back(system_id)
    try:
        ok, output = updates.hold(system_id, package, on)
        detail = "" if ok else (output.strip().splitlines() or ["–"])[-1][:300]
    except updates.NotPossible:
        raise HTTPException(404, "error.404")
    except ssh.SshError as exc:
        ok, detail = False, _why(request, exc)
    with db.get() as conn:
        audit.record(conn, "host_hold" if on else "host_unhold", who=user, system={"id": entry["id"], "name": entry["name"]}, ok=ok,
                     detail="{}{}".format(package, ": " + detail if detail else ""), ip=client_ip(request))
    if ok:
        flash(request, "upd.hold_on" if on else "upd.hold_off", package=package)
    else:
        flash(request, "upd.failed", "error", reason=detail or "–")
    return _back(system_id)


@router.get("/{system_id}/eingriff")
def action_form(request: Request, system_id: int, art: str = "", error: str = None, status: int = 200):
    user, entry = _writer(request, system_id)
    if not _offered(entry, art):
        raise HTTPException(404, "error.404")
    return render(request, "systeme_action.html", {"entry": entry, "action": art, "error": error}, status=status)


@router.post("/{system_id}/eingriff")
def action_do(request: Request, system_id: int, art: str = Form(""), name: str = Form(""), csrf: str = Form("")):
    """Updates einspielen oder neu starten – beides verlangt den eingetippten Namen des Systems."""
    require_csrf(request, csrf)
    user, entry = _writer(request, system_id)
    if not _offered(entry, art):
        raise HTTPException(400, "error.400")
    if " ".join(name.split()).casefold() != entry["name"].casefold():
        return action_form(request, system_id, art, error="ipmi.act_name_wrong", status=400)        # nichts gesendet
    system = {"id": entry["id"], "name": entry["name"]}
    if art == "neustart":
        try:
            updates.reboot(system_id)
            ok, detail = True, ""
        except updates.NotPossible:
            raise HTTPException(404, "error.404")
        except ssh.SshError as exc:
            ok, detail = False, _why(request, exc)
        with db.get() as conn:
            audit.record(conn, "host_reboot", who=user, system=system, ok=ok, detail=detail, ip=client_ip(request))
        if ok:
            flash(request, "upd.reboot_sent")
        else:
            flash(request, "upd.failed", "error", reason=detail)
        return _back(system_id)
    with db.get() as conn:
        job_id = updates.start(conn, user, system, art)
        audit.record(conn, "host_update", who=user, system=system, detail=art, ip=client_ip(request))
    return RedirectResponse("/systeme/{}/lauf/{}".format(system_id, job_id), status_code=303)


@router.get("/{system_id}/lauf/{job_id}")
def run_page(request: Request, system_id: int, job_id: int):
    """Ein Lauf mit seiner Ausgabe; solange er läuft, lädt sich die Seite alle paar Sekunden neu."""
    require_module(request, "systeme")
    with db.get() as conn:
        entry = hosts.state(conn, system_id)
        job = tasks.job(conn, job_id)
    if not entry or not job or job["kind"] != updates.KIND or job["system_id"] != system_id:
        raise HTTPException(404, "error.404")
    return render(request, "systeme_lauf.html", {"entry": entry, "job": job, "busy": job["state"] in ("queued", "running"),
                                                 "timer": tasks.running()})
