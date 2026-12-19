"""Modul Systeme: Update-Pläne – mehrere Server in fester Reihenfolge, auf Knopfdruck oder nach Zeitplan."""
import json
from datetime import datetime

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse

from . import audit, db, hosts, modules, plans, tasks
from .security import require_csrf
from .web import client_ip, flash, render, require_module

router = APIRouter(prefix="/systeme/plaene")


def _when(moment):
    return moment.strftime("%d.%m.%Y %H:%M") if moment else ""


def _blank(group=None, servers=()):
    """Ein leerer Plan fürs Formular; mit ``group`` sind die Server dieser Gruppe schon der Reihe nach eingetragen."""
    chosen = [s["id"] for s in servers if group and s["group_id"] == group]
    return {"name": "", "mode": "alles", "pos": {sid: n for n, sid in enumerate(chosen, 1)}, "reboot": False, "keep_going": False, "apps": False,
            "notify": "fehler", "scheduled": False, "days": [], "start_at": "", "window_min": 120}


def _values(entry):
    return dict(entry, pos={sid: n for n, sid in enumerate(entry["systems"], 1)})


def _typed(form, servers):
    """Was im Formular stand – damit nach einer Fehlermeldung nichts verloren ist."""
    return {"name": form.get("name", ""), "mode": form.get("mode", "alles"),
            "pos": {s["id"]: form.get("pos_{}".format(s["id"]), "") for s in servers}, "reboot": form.get("reboot") == "1", "apps": form.get("apps") == "1",
            "keep_going": form.get("keep_going") == "1", "notify": form.get("notify", "fehler"), "scheduled": form.get("scheduled") == "1",
            "days": [d for d in range(7) if form.get("day_{}".format(d)) == "1"], "start_at": form.get("start_at", ""),
            "window_min": form.get("window_min", "")}


def _page(request, conn, entry, values, error=None, status=200):
    servers = hosts.overview(conn)
    groups = []
    for s in servers:
        if s["group_id"] and (s["group_id"], s["group_name"]) not in groups:
            groups.append((s["group_id"], s["group_name"]))
    return render(request, "plan.html", {
        "edit": entry, "v": values, "servers": servers, "groups": groups, "error": error, "MODES": plans.MODES, "NOTIFY": plans.NOTIFY,
        "WINDOW": plans.WINDOW, "now": datetime.now().strftime("%H:%M"), "next": _when(plans.next_run(entry)) if entry else "",
        "runs": plans.recent(conn, entry["id"]) if entry else [], "busy": plans.running(conn, entry["id"]) if entry else None},
        status=status)


@router.get("")
def index(request: Request):
    user = require_module(request, "systeme")
    with db.get() as conn:
        found = plans.plans(conn)
        for entry in found:
            entry["next"] = _when(plans.next_run(entry))
            runs = plans.recent(conn, entry["id"], 1)
            entry["last"] = runs[0] if runs else None
    return render(request, "plaene.html", {"plans": found, "can_write": user["rights"]["systeme"] >= modules.WRITE})


@router.get("/neu")
def new(request: Request, gruppe: int = 0):
    require_module(request, "systeme", write=True)
    with db.get() as conn:
        return _page(request, conn, None, _blank(gruppe, hosts.overview(conn)))


@router.post("/neu")
async def create(request: Request):
    form = await request.form()
    require_csrf(request, form.get("csrf", ""))
    user = require_module(request, "systeme", write=True)
    with db.get() as conn:
        try:
            plan_id = plans.save(conn, None, form)
        except plans.Invalid as exc:
            return _page(request, conn, None, _typed(form, hosts.overview(conn)), error=str(exc), status=400)
        audit.record(conn, "plan_saved", who=user, detail=plans.plan(conn, plan_id)["name"], ip=client_ip(request))
    flash(request, "plan.saved")
    return RedirectResponse("/systeme/plaene/{}".format(plan_id), status_code=303)


@router.get("/lauf/{job_id}")
def run_page(request: Request, job_id: int):
    """Ein Lauf eines Plans mit seinem Protokoll; solange er läuft, lädt sich die Seite alle paar Sekunden neu."""
    user = require_module(request, "systeme")
    with db.get() as conn:
        job = tasks.job(conn, job_id)
        if not job or job["kind"] != plans.KIND:
            raise HTTPException(404, "error.404")
        # die Aufträge der einzelnen Server, die dieser Lauf angestossen hat
        steps = db.all_(conn, "SELECT j.id, j.state, j.result, j.system_id, s.name AS system_name FROM jobs j LEFT JOIN systems s "
                              "ON s.id=j.system_id WHERE j.kind='linux_update' AND j.id > ? AND j.created_at >= ? AND "
                              "(? = '' OR j.created_at <= ?) ORDER BY j.id",
                        (job_id, job["started_at"] or job["created_at"], job["finished_at"] or "", job["finished_at"] or ""))
    params = json.loads(job["params"] or "{}")
    steps = [s for s in steps if s["system_id"] in (params.get("systems") or [])]
    return render(request, "plan_lauf.html", {"job": job, "plan_id": params.get("plan_id"), "steps": steps,
                                              "busy": job["state"] in ("queued", "running"), "timer": tasks.running(),
                                              "can_write": user["rights"]["systeme"] >= modules.WRITE})


@router.get("/{plan_id}")
def edit(request: Request, plan_id: int):
    require_module(request, "systeme", write=True)
    with db.get() as conn:
        entry = plans.plan(conn, plan_id)
        if not entry:
            raise HTTPException(404, "error.404")
        return _page(request, conn, entry, _values(entry))


@router.post("/{plan_id}")
async def change(request: Request, plan_id: int):
    form = await request.form()
    require_csrf(request, form.get("csrf", ""))
    user = require_module(request, "systeme", write=True)
    action = form.get("action", "save")
    with db.get() as conn:
        entry = plans.plan(conn, plan_id)
        if not entry:
            raise HTTPException(404, "error.404")
        if action == "delete":
            plans.delete(conn, plan_id)
            audit.record(conn, "plan_deleted", who=user, detail=entry["name"], ip=client_ip(request))
            flash(request, "plan.deleted")
            return RedirectResponse("/systeme/plaene", status_code=303)
        if action == "run":
            # wie jeder Eingriff an einem Server: erst mit dem eingetippten Namen
            if " ".join(str(form.get("confirm", "")).split()).casefold() != entry["name"].casefold():
                return _page(request, conn, entry, _values(entry), error="plan.name_wrong", status=400)
            if not entry["systems"]:
                return _page(request, conn, entry, _values(entry), error="plan.err_servers", status=400)
            job_id = plans.start(conn, entry, user)
            audit.record(conn, "plan_run", who=user, detail=entry["name"], ip=client_ip(request))
            return RedirectResponse("/systeme/plaene/lauf/{}".format(job_id), status_code=303)
        try:
            plans.save(conn, plan_id, form)
        except plans.Invalid as exc:
            return _page(request, conn, entry, _typed(form, hosts.overview(conn)), error=str(exc), status=400)
        audit.record(conn, "plan_saved", who=user, detail=plans.plan(conn, plan_id)["name"], ip=client_ip(request))
    flash(request, "plan.saved")
    return RedirectResponse("/systeme/plaene/{}".format(plan_id), status_code=303)
