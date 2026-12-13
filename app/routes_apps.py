"""Modul Anwendungen: überwachen, schalten, Protokoll lesen. Anlegen und ändern dürfen nur Administratoren."""
import time

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from starlette.concurrency import run_in_threadpool

from . import apps, audit, charts, db, hosts, metrics, modules, ssh, systems
from .routes_hosts import duration, size
from .security import require_csrf
from .web import client_ip, flash, render, require_admin, require_module, tr

router = APIRouter(prefix="/anwendungen")
CONFIRM = ("stop", "restart")       # verlangen den eingetippten Namen der Anwendung


def _load(conn, app_id):
    entry = apps.get(conn, app_id)
    if not entry:
        raise HTTPException(404, "error.404")
    return entry


def _why(request, exc):
    """Der Grund eines gescheiterten Eingriffs in Worten."""
    if exc.cause in ("unlisted", "locked", "noaccess"):
        return tr(request, "app.cause_" + exc.cause)
    return "{} {}".format(tr(request, "host.cause_" + exc.cause) if exc.cause in ("auth", "hostkey", "silent", "script") else "", exc).strip()


@router.get("")
def overview(request: Request):
    user = require_module(request, "anwendungen")
    with db.get() as conn:
        entries = apps.overview(conn)
    blocks = {}
    for entry in entries:
        blocks.setdefault((entry["system_id"], entry["system_name"]), []).append(entry)
    return render(request, "anwendungen.html", {"blocks": blocks, "size": size, "is_admin": user["role"] == "admin"})


def _form(request, conn, entry, values=None, error=None, status=200):
    return render(request, "anwendung_form.html", {"edit": entry, "v": values if values is not None else (entry or {}),
                                                   "systems": [s for block in systems.grouped(conn) for s in block["systems"]],
                                                   "error": error}, status=status)


@router.get("/neu")
def new(request: Request, system: int = 0):
    require_admin(request)
    with db.get() as conn:
        return _form(request, conn, None, {"system_id": system, "verify": 1})


@router.post("/neu")
async def create(request: Request):
    form = await request.form()
    require_csrf(request, str(form.get("csrf", "")))
    admin = require_admin(request)
    with db.get() as conn:
        try:
            app_id = apps.save(conn, None, form)
        except apps.Invalid as exc:
            return _form(request, conn, None, dict(form), tr(request, exc.key, **exc.kw), status=400)
        entry = apps.get(conn, app_id)
        audit.record(conn, "app_saved", who=admin, system={"id": entry["system_id"], "name": entry["system_name"]}, detail=entry["name"],
                     ip=client_ip(request))
    await run_in_threadpool(apps.poll_system, entry["system_id"])      # im eigenen Faden: Der Dienst antwortet währenddessen weiter
    flash(request, "app.saved")
    return RedirectResponse("/anwendungen/{}".format(app_id), status_code=303)


@router.get("/{app_id}")
def detail(request: Request, app_id: int, wert: str = "", zeit: str = "", protokoll: int = 0):
    user = require_module(request, "anwendungen")
    can_write = user["rights"]["anwendungen"] >= modules.WRITE
    with db.get() as conn:
        entry = _load(conn, app_id)
        host = hosts.state(conn, entry["system_id"])
        prefix = "app:{}:".format(app_id)
        known = [m[len(prefix):] for m in metrics.metrics(conn, entry["system_id"]) if m.startswith(prefix)]
        metric = wert if wert in known else (known[0] if known else "")
        span = zeit if zeit in metrics.RANGES else metrics.DEFAULT_RANGE
        now = int(time.time())
        points = metrics.series(conn, entry["system_id"], prefix + metric, span, now) if metric else []
    chart = charts.line(points, now - metrics.RANGES[span][0], now, (), metric, floor=0)
    lines, log_error = None, ""
    # Das Protokoll kann Vertrauliches enthalten: nur mit Schreibrecht, und das Lesen steht im Protokoll von Maschinist.
    # Gefragt wird der Server nur, wenn er den Dienst freigegeben hat – sonst lehnte er ohnehin ab.
    if protokoll and can_write and entry["unit"] and entry["released"] and host and host["can_apps"]:
        try:
            lines = apps.log(entry)
        except ssh.SshError as exc:
            log_error = _why(request, exc)
        with db.get() as conn:
            audit.record(conn, "app_log", who=user, system={"id": entry["system_id"], "name": entry["system_name"]}, detail=entry["name"],
                         ok=not log_error, ip=client_ip(request))
    state = entry["unit_state"]
    return render(request, "anwendung.html", {
        "entry": entry, "state": state, "http": entry["http"], "host": host, "known": known, "metric": metric, "span": span,
        "ranges": list(metrics.RANGES), "chart": chart, "n_points": len(points), "size": size,
        "up": duration(now - state["since"]) if state.get("since") else None, "lines": lines, "log_error": log_error,
        "can_write": can_write, "is_admin": user["role"] == "admin", "CERT_WARN": apps.CERT_WARN,
        "can_apps": bool(host and host["can_apps"]), "can_update": bool(host and host["can_update"]),
        "reason": apps.http_reason(entry["http"])})


@router.post("/{app_id}")
def refresh(request: Request, app_id: int, csrf: str = Form("")):
    require_csrf(request, csrf)
    require_module(request, "anwendungen")
    with db.get() as conn:
        entry = _load(conn, app_id)
    if apps.poll_system(entry["system_id"]) is None:
        flash(request, "host.busy", "error")
    else:
        flash(request, "app.refreshed")
    return RedirectResponse("/anwendungen/{}".format(app_id), status_code=303)


@router.get("/{app_id}/bearbeiten")
def edit(request: Request, app_id: int):
    require_admin(request)
    with db.get() as conn:
        return _form(request, conn, _load(conn, app_id))


@router.post("/{app_id}/bearbeiten")
async def change(request: Request, app_id: int):
    form = await request.form()
    require_csrf(request, str(form.get("csrf", "")))
    admin = require_admin(request)
    with db.get() as conn:
        entry = _load(conn, app_id)
        system = {"id": entry["system_id"], "name": entry["system_name"]}
        if form.get("action") == "delete":
            apps.delete(conn, app_id)
            audit.record(conn, "app_deleted", who=admin, system=system, detail=entry["name"], ip=client_ip(request))
            flash(request, "app.deleted", name=entry["name"])
            return RedirectResponse("/anwendungen", status_code=303)
        try:
            apps.save(conn, app_id, form)
        except apps.Invalid as exc:
            return _form(request, conn, entry, dict(form), tr(request, exc.key, **exc.kw), status=400)
        entry = apps.get(conn, app_id)
        audit.record(conn, "app_saved", who=admin, system={"id": entry["system_id"], "name": entry["system_name"]}, detail=entry["name"],
                     ip=client_ip(request))
    await run_in_threadpool(apps.poll_system, entry["system_id"])      # im eigenen Faden: Der Dienst antwortet währenddessen weiter
    flash(request, "app.saved")
    return RedirectResponse("/anwendungen/{}".format(app_id), status_code=303)


def _writer(request, app_id, art):
    user = require_module(request, "anwendungen", write=True)
    with db.get() as conn:
        entry = _load(conn, app_id)
    if art not in apps.ACTIONS or not entry["unit"]:
        raise HTTPException(400, "error.400")
    return user, entry


@router.get("/{app_id}/eingriff")
def action_form(request: Request, app_id: int, art: str = "", error: str = None, status: int = 200):
    user, entry = _writer(request, app_id, art)
    return render(request, "anwendung_action.html", {"entry": entry, "action": art, "error": error, "confirm": art in CONFIRM}, status=status)


@router.post("/{app_id}/eingriff")
def action_do(request: Request, app_id: int, art: str = Form(""), name: str = Form(""), csrf: str = Form("")):
    """Den Dienst der Anwendung schalten. Stoppen und neu starten verlangen den eingetippten Namen der Anwendung."""
    require_csrf(request, csrf)
    user, entry = _writer(request, app_id, art)
    if art in CONFIRM and " ".join(name.split()).casefold() != entry["name"].casefold():
        return action_form(request, app_id, art, error="app.name_wrong", status=400)        # nichts gesendet
    try:
        ok, detail = apps.act(entry, art)
    except ssh.SshError as exc:
        ok, detail = False, _why(request, exc)
    with db.get() as conn:
        audit.record(conn, "app_action", who=user, system={"id": entry["system_id"], "name": entry["system_name"]}, ok=ok,
                     detail="{} {}{}".format(art, entry["name"], ": " + detail if detail and not ok else ""), ip=client_ip(request))
    apps.poll_system(entry["system_id"])
    if ok:
        flash(request, "app.done_" + art, name=entry["name"])
    else:
        flash(request, "upd.failed", "error", reason=detail or "–")
    return RedirectResponse("/anwendungen/{}".format(app_id), status_code=303)
