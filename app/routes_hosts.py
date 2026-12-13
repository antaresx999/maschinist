"""Modul Systeme: Stand der Server über SSH – lesen."""
import time

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from . import charts, db, hosts, metrics
from .security import require_csrf
from .web import flash, render, require_module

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
        entries = hosts.overview(conn)
    return render(request, "systeme.html", {"entries": entries, "size": size, "duration": duration,
                                            "DISK_WARN": hosts.DISK_WARN, "DISK_CRIT": hosts.DISK_CRIT})


@router.get("/{system_id}")
def detail(request: Request, system_id: int, wert: str = "", zeit: str = ""):
    require_module(request, "systeme")
    with db.get() as conn:
        entry = hosts.state(conn, system_id)
        if not entry:
            raise HTTPException(404, "error.404")
        known = known_metrics(conn, system_id)
        metric = wert if wert in known else (known[0] if known else "")
        span = zeit if zeit in metrics.RANGES else metrics.DEFAULT_RANGE
        now = int(time.time())
        points = metrics.series(conn, system_id, hosts.PREFIX + metric, span, now) if metric else []
    marks = [(hosts.DISK_WARN, "warn"), (hosts.DISK_CRIT, "crit")] if metric.startswith("disk:") else ()
    chart = charts.line(points, now - metrics.RANGES[span][0], now, marks, metric, floor=0)
    return render(request, "systeme_system.html", {
        "entry": entry, "known": known, "metric": metric, "span": span, "ranges": list(metrics.RANGES), "chart": chart,
        "n_points": len(points), "size": size, "duration": duration, "DISK_WARN": hosts.DISK_WARN, "DISK_CRIT": hosts.DISK_CRIT,
        "lists_age": None if not entry["lists"] else max(int(now - entry["lists"]) // 86400, 0),
        "disks": hosts.split_disks(entry["data"].get("disks", []))})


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
