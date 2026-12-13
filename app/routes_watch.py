"""Störungen (für alle mit Recht am jeweiligen Modul) und Meldungen: Kanäle, Regeln, Ruhezeit (nur Administratoren)."""
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse
from starlette.concurrency import run_in_threadpool

from . import audit, db, modules, notify, reach, watch
from .security import require_csrf
from .web import client_ip, flash, lang_of, render, require_admin, require_user, tr

router = APIRouter()
HERE = "/admin/meldungen"


def back(url=HERE):
    return RedirectResponse(url, status_code=303)


def readable(user):
    """Die Module, deren Störungen der Benutzer sehen darf (None = alle)."""
    if user["role"] == "admin":
        return None
    return {key for key, level in user["rights"].items() if level >= modules.READ}


@router.get("/stoerungen")
def incidents_page(request: Request):
    user = require_user(request)
    allowed = readable(user)
    with db.get() as conn:
        ctx = {"open": watch.incidents(conn, allowed), "closed": watch.incidents(conn, allowed, open_only=False, limit=30),
               "reach": reach.overview(conn) if allowed is None or "systeme" in allowed else []}
    return render(request, "stoerungen.html", ctx)


def _page(request, status=200, **extra):
    with db.get() as conn:
        ctx = {"channels": notify.channels(conn), "rules": watch.rules(conn), "st": notify.settings(conn),
               "limits": watch.limits(conn), "beat": watch.heartbeat(conn),
               "waiting": notify.waiting(conn), "quiet_now": notify.quiet(conn), "SEVERITIES": watch.SEVERITIES, "max_tries": notify.MAX_TRIES}
    ctx.update(extra)
    return render(request, "admin_meldungen.html", ctx, status=status)


@router.get(HERE)
def notify_page(request: Request):
    require_admin(request)
    return _page(request)


@router.post(HERE)
async def notify_change(request: Request):
    form = await request.form()
    require_csrf(request, str(form.get("csrf", "")))
    admin = require_admin(request)
    action = form.get("action")
    try:
        with db.get() as conn:
            if action == "rules":
                watch.save_rules(conn, form)
                audit.record(conn, "watch_rules", who=admin, ip=client_ip(request))
                flash(request, "watch.rules_saved")
            elif action == "settings":
                notify.save_settings(conn, form)
                audit.record(conn, "notify_settings", who=admin, ip=client_ip(request))
                flash(request, "ntf.settings_saved")
            elif action == "limits":
                saved = watch.save_limits(conn, form)
                audit.record(conn, "watch_limits", who=admin, ip=client_ip(request),
                             detail=", ".join("{}={}".format(k, v) for k, v in saved.items()))
                flash(request, "watch.limits_saved")
                return back(HERE + "#schwellen")
            elif action == "heartbeat":
                watch.save_heartbeat(conn, form)
                audit.record(conn, "watch_heartbeat", who=admin, ip=client_ip(request),
                             detail="ein" if str(form.get("heartbeat_url") or "").strip() else "aus")
                flash(request, "watch.heartbeat_saved")
                return back(HERE + "#lebenszeichen")
            elif action == "heartbeat_test":
                pass            # der Aufruf selbst geht ohne offene Verbindung zur Datenbank hinaus
            else:
                raise HTTPException(400, "error.400")
    except notify.Invalid as exc:
        flash(request, exc.key, "error", **exc.kw)
        return back(HERE + {"limits": "#schwellen", "heartbeat": "#lebenszeichen"}.get(action, ""))
    if action == "heartbeat_test":
        went = await run_in_threadpool(watch.beat, True)
        with db.get() as conn:
            found = watch.heartbeat(conn)
        if went:
            flash(request, "watch.heartbeat_ok")
        else:
            flash(request, "watch.heartbeat_failed", "error", reason=found["error"] or tr(request, "watch.heartbeat_off"))
        return back(HERE + "#lebenszeichen")
    return back()


def _channel_form(request, row, kind, values=None, error=None, status=200):
    return render(request, "admin_kanal.html", {"edit": row, "kind": kind, "v": values if values is not None else (row or {}).get("config", {}),
                                                "name": (values or {}).get("name") if values else (row or {}).get("name", ""),
                                                "error": error, "SECURITY": notify.SECURITY}, status=status)


@router.get(HERE + "/kanal/neu")
def channel_new_form(request: Request, art: str = "email"):
    require_admin(request)
    if art not in notify.KINDS:
        raise HTTPException(404, "error.404")
    return _channel_form(request, None, art)


@router.post(HERE + "/kanal/neu")
async def channel_new(request: Request):
    form = await request.form()
    require_csrf(request, str(form.get("csrf", "")))
    admin = require_admin(request)
    kind = str(form.get("kind", ""))
    if kind not in notify.KINDS:
        raise HTTPException(400, "error.400")
    try:
        with db.get() as conn:
            channel_id = notify.save_channel(conn, None, kind, form)
            audit.record(conn, "channel_saved", who=admin, detail="{} ({})".format(" ".join(str(form.get("name", "")).split()), kind),
                         ip=client_ip(request))
    except notify.Invalid as exc:
        return _channel_form(request, None, kind, dict(form), tr(request, exc.key, **exc.kw), status=400)
    flash(request, "ntf.channel_saved")
    return back("{}/kanal/{}".format(HERE, channel_id))


def _load(conn, channel_id):
    row = notify.channel(conn, channel_id)
    if not row:
        raise HTTPException(404, "error.404")
    return row


@router.get(HERE + "/kanal/{channel_id}")
def channel_form(request: Request, channel_id: int):
    require_admin(request)
    with db.get() as conn:
        row = _load(conn, channel_id)
    return _channel_form(request, row, row["kind"])


@router.post(HERE + "/kanal/{channel_id}")
async def channel_change(request: Request, channel_id: int):
    form = await request.form()
    require_csrf(request, str(form.get("csrf", "")))
    admin = require_admin(request)
    action, here = form.get("action"), "{}/kanal/{}".format(HERE, channel_id)
    with db.get() as conn:
        row = _load(conn, channel_id)
        if action == "save":
            try:
                notify.save_channel(conn, channel_id, row["kind"], form)
            except notify.Invalid as exc:
                return _channel_form(request, row, row["kind"], dict(form), tr(request, exc.key, **exc.kw), status=400)
            audit.record(conn, "channel_saved", who=admin, detail="{} ({})".format(row["name"], row["kind"]), ip=client_ip(request))
            flash(request, "ntf.channel_saved")
            return back(here)
        if action == "delete":
            notify.delete_channel(conn, channel_id)
            audit.record(conn, "channel_deleted", who=admin, detail=row["name"], ip=client_ip(request))
            flash(request, "ntf.channel_deleted", name=row["name"])
            return back()
    if action == "test":        # gesendet wird ohne offene Verbindung zur Datenbank
        error = await run_in_threadpool(notify.test, channel_id, lang_of(request))
        with db.get() as conn:
            audit.record(conn, "channel_test", who=admin, detail=row["name"] + (": " + error if error else ""), ok=not error,
                         ip=client_ip(request))
        if error:
            flash(request, "ntf.test_failed", "error", reason=error)
        else:
            flash(request, "ntf.test_sent")
        return back(here)
    raise HTTPException(400, "error.400")
