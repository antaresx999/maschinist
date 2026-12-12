"""Modul IPMI: Stand der Server über ihren Verwaltungsanschluss (BMC) – lesen."""
import time

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from . import bmc, charts, db, ipmi, metrics
from .security import require_csrf
from .web import flash, render, require_module

router = APIRouter(prefix="/ipmi")

UNITS = {"degrees C": "°C", "Volts": "V", "Watts": "W", "Amps": "A", "RPM": "RPM"}
POWER = "Stromaufnahme"      # Name der Stromaufnahme in der Auswahl der Grafik


def number(value):
    """39.0 -> «39», 12.192 -> «12.192»"""
    return "–" if value is None else ("%.3f" % value).rstrip("0").rstrip(".")


def limits(sensor):
    """Grenzwerte in Kurzform: {"warn": "< 700 · > 25300", "crit": "…"}. Untere Grenzen, die alle gleich sind,
    hat der Hersteller nicht gesetzt – sie fallen weg."""
    found = sensor.get("limits", {})
    lower = [found.get(k) for k in ("lnc", "lcr", "lnr")]
    use_lower = len({v for v in lower if v is not None}) > 1

    def pair(low, high):
        parts = (["< " + number(found[low])] if use_lower and low in found else []) + \
                (["> " + number(found[high])] if high in found else [])
        return " · ".join(parts)

    return {"warn": pair("lnc", "unc"), "crit": pair("lcr", "ucr")}


def marks(sensor):
    found = sensor.get("limits", {})
    return [(found[k], kind) for k, kind in (("unc", "warn"), ("ucr", "crit"), ("lnc", "warn"), ("lcr", "crit")) if k in found]


@router.get("")
def overview(request: Request):
    require_module(request, "ipmi")
    with db.get() as conn:
        entries = bmc.overview(conn)
    for entry in entries:
        entry["top"] = bmc.highlights(entry)
    return render(request, "ipmi.html", {"entries": entries, "tool": ipmi.version(), "number": number, "UNITS": UNITS})


@router.get("/{system_id}")
def detail(request: Request, system_id: int, wert: str = "", zeit: str = ""):
    require_module(request, "ipmi")
    with db.get() as conn:
        entry = bmc.state(conn, system_id)
        if not entry:
            raise HTTPException(404, "error.404")
        groups = bmc.grouped_sensors(entry)
        known = [m[len(bmc.PREFIX):] for m in metrics.metrics(conn, system_id) if m.startswith(bmc.PREFIX)]
        top = bmc.highlights(entry)
        metric = wert if wert in known else (top["hottest"]["name"] if top["hottest"] and top["hottest"]["name"] in known
                                             else known[0] if known else "")
        span = zeit if zeit in metrics.RANGES else metrics.DEFAULT_RANGE
        now = int(time.time())
        points = metrics.series(conn, system_id, bmc.PREFIX + metric, span, now) if metric else []
        events = bmc.events(conn, system_id)
    sensor = next((s for s in entry["sensors"] if s["name"] == metric), None)
    chart = charts.line(points, now - metrics.RANGES[span][0], now, marks(sensor) if sensor else (), metric)
    return render(request, "ipmi_system.html", {
        "entry": entry, "groups": groups, "events": events, "known": known, "metric": metric, "span": span,
        "ranges": list(metrics.RANGES), "chart": chart, "n_points": len(points), "number": number, "limits": limits,
        "UNITS": UNITS, "POWER": POWER, "unit": UNITS.get(sensor["unit"], sensor["unit"]) if sensor else ("W" if metric == POWER else "")})


@router.post("/{system_id}")
def refresh(request: Request, system_id: int, csrf: str = Form("")):
    """«Jetzt abfragen»: liest den BMC sofort, samt Ereignissen und Angaben zur Hardware."""
    require_csrf(request, csrf)
    require_module(request, "ipmi")
    with db.get() as conn:
        if not bmc.state(conn, system_id):
            raise HTTPException(404, "error.404")
    answered = bmc.poll(system_id, force=True)
    if answered is None:
        flash(request, "ipmi.busy", "error")
    elif answered:
        flash(request, "ipmi.refreshed")
    else:
        flash(request, "ipmi.no_answer", "error")
    return RedirectResponse("/ipmi/{}".format(system_id), status_code=303)
