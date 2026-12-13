"""Modul Systeme: Geräte über SNMP (zuerst die Synology) – lesen und über das Netz wecken."""
import time

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from . import audit, charts, db, metrics, modules, nas, watch
from .routes_hosts import duration, size
from .security import require_csrf
from .web import client_ip, flash, render, require_module, tr

router = APIRouter(prefix="/systeme/geraete")
FIXED = ("temp", "load", "cpu", "mem")       # Messwerte in dieser Reihenfolge in der Auswahl; danach Volumes und Platten


def known_metrics(conn, system_id):
    names = [m[len(nas.PREFIX):] for m in metrics.metrics(conn, system_id) if m.startswith(nas.PREFIX)]
    return [n for n in FIXED if n in names] + sorted(n for n in names if n.startswith("vol:")) + sorted(n for n in names if n.startswith("disk:"))


@router.get("/{system_id}")
def detail(request: Request, system_id: int, wert: str = "", zeit: str = ""):
    user = require_module(request, "systeme")
    with db.get() as conn:
        entry = nas.state(conn, system_id)
        if not entry:
            raise HTTPException(404, "error.404")
        known, limits = known_metrics(conn, system_id), watch.limits(conn)
        metric = wert if wert in known else (known[0] if known else "")
        span = zeit if zeit in metrics.RANGES else metrics.DEFAULT_RANGE
        now = int(time.time())
        points = metrics.series(conn, system_id, nas.PREFIX + metric, span, now) if metric else []
    marks = [(limits["disk_warn"], "warn"), (limits["disk_crit"], "crit")] if metric.startswith("vol:") else ()
    chart = charts.line(points, now - metrics.RANGES[span][0], now, marks, metric, floor=0)
    t = lambda key, **kw: tr(request, key, **kw)        # noqa: E731
    return render(request, "nas_geraet.html", {
        "entry": entry, "known": known, "metric": metric, "span": span, "ranges": list(metrics.RANGES), "chart": chart,
        "n_points": len(points), "size": size, "duration": duration, "reasons": [(r[0], nas.reason_text(r, t)) for r in entry["reasons"]],
        "raid_key": nas.raid_key, "macs": nas.macs_of(entry), "VOLUME_WARN": limits["disk_warn"], "VOLUME_CRIT": limits["disk_crit"],
        "can_write": user["rights"]["systeme"] >= modules.WRITE})


@router.post("/{system_id}")
def refresh(request: Request, system_id: int, csrf: str = Form("")):
    """«Jetzt abfragen»: liest das Gerät sofort, samt seinen Netzwerkkarten."""
    require_csrf(request, csrf)
    require_module(request, "systeme")
    with db.get() as conn:
        if not nas.state(conn, system_id):
            raise HTTPException(404, "error.404")
    answered = nas.poll(system_id, force=True)
    if answered is None:
        flash(request, "host.busy", "error")
    elif answered:
        flash(request, "nas.refreshed")
    else:
        flash(request, "nas.no_answer", "error")
    return RedirectResponse("/systeme/geraete/{}".format(system_id), status_code=303)


@router.post("/{system_id}/wecken")
def wake(request: Request, system_id: int, csrf: str = Form("")):
    """Schickt das Paket, das ein ausgeschaltetes Gerät über das Netz einschaltet. Ob es ankam, zeigt erst die nächste Abfrage."""
    require_csrf(request, csrf)
    user = require_module(request, "systeme", write=True)
    with db.get() as conn:
        entry = nas.state(conn, system_id)
    if not entry:
        raise HTTPException(404, "error.404")
    try:
        sent = nas.wake(entry)
        ok, detail = True, ", ".join(sent)
    except OSError as exc:
        ok, detail = False, str(exc)
    with db.get() as conn:
        audit.record(conn, "wol_sent", who=user, system={"id": entry["id"], "name": entry["name"]}, ok=ok, detail=detail, ip=client_ip(request))
    if ok:
        flash(request, "nas.wake_sent")
    else:
        flash(request, "nas.wake_failed", "error", reason=detail)
    return RedirectResponse("/systeme/geraete/{}#netz".format(system_id), status_code=303)
