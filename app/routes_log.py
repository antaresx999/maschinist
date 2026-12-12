"""Protokoll der Eingriffe und Aufträge (nur Administratoren, nur zum Lesen)."""
from fastapi import APIRouter, HTTPException, Request

from . import audit, db, tasks
from .web import render, require_admin

router = APIRouter(prefix="/admin")


@router.get("/protokoll")
def audit_page(request: Request, aktion: str = "", system: int = 0, benutzer: str = "", seite: int = 1):
    require_admin(request)
    with db.get() as conn:
        rows, more = audit.entries(conn, aktion, system, benutzer.strip(), seite)
        users, systems_seen = audit.names(conn)
    return render(request, "admin_audit.html", {
        "rows": rows, "more": more, "page": max(seite, 1), "actions": audit.ACTIONS, "users": users,
        "systems_seen": systems_seen,
        "f": {"aktion": aktion if aktion in audit.ACTIONS else "", "system": system, "benutzer": benutzer.strip()}})


@router.get("/auftraege")
def jobs_page(request: Request):
    require_admin(request)
    with db.get() as conn:
        rows = tasks.jobs(conn)
    return render(request, "admin_jobs.html", {"rows": rows, "busy": any(r["state"] in ("queued", "running") for r in rows),
                                               "timer": tasks.running()})


@router.get("/auftraege/{job_id}")
def job_page(request: Request, job_id: int):
    require_admin(request)
    with db.get() as conn:
        row = tasks.job(conn, job_id)
    if not row:
        raise HTTPException(404, "error.404")
    return render(request, "admin_job.html", {"job": row, "busy": row["state"] in ("queued", "running")})
