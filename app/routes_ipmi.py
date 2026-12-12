"""Modul IPMI: Stand der Server über ihren Verwaltungsanschluss (BMC) – lesen."""
import time

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from . import audit, bmc, charts, db, ipmi, metrics, modules
from .security import require_csrf
from .web import client_ip, flash, render, require_module, tr

router = APIRouter(prefix="/ipmi")

UNITS = {"degrees C": "°C", "Volts": "V", "Watts": "W", "Amps": "A", "RPM": "RPM"}
POWER = "Stromaufnahme"      # Name der Stromaufnahme in der Auswahl der Grafik
DANGEROUS = ("soft", "off", "reset", "cycle")      # hält den Server an: verlangt den eingetippten Namen des Systems


def number(value):
    """39.0 -> «39», 12.192 -> «12.192»"""
    return "–" if value is None else ("%.3f" % value).rstrip("0").rstrip(".")


def limits(sensor):
    """Grenzwerte in Kurzform, so wie das Gerät sie führt: {"warn": "< 700 · > 25300", "crit": "…"}.
    Welche Grenzen es gibt, legt der Hersteller fest – manche Platine kennt nur «kritisch»."""
    found = sensor.get("limits", {})

    def pair(low, high):
        parts = (["< " + number(found[low])] if low in found else []) + (["> " + number(found[high])] if high in found else [])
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
    user = require_module(request, "ipmi")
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
        "can_write": user["rights"]["ipmi"] >= modules.WRITE, "dangerous": DANGEROUS, "boot_devices": ipmi.BOOT,
        "policies": ipmi.POLICIES,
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


# --------------------------------------------------------------------------- #
# Eingriffe: schalten, Startgerät, Lampe, Gehäusekontakt
# --------------------------------------------------------------------------- #



def _writer(request, system_id):
    """Benutzer mit Schreibrecht und der Stand des Systems – oder 403/404."""
    user = require_module(request, "ipmi", write=True)
    with db.get() as conn:
        entry = bmc.state(conn, system_id)
    if not entry:
        raise HTTPException(404, "error.404")
    return user, entry


def _do(request, user, entry, what, kind, detail, refresh=False, **params):
    """Schickt den Eingriff an den BMC, hält ihn im Protokoll fest und gibt (gelungen, Antwort oder Grund) zurück.
    ``refresh``: danach auch die Einstellungen und Ereignisse neu lesen, nicht nur den Stand."""
    try:
        said, ok = bmc.act(entry["id"], kind, **params), True
    except bmc.NotPossible:
        said, ok = tr(request, "ipmi.act_not_possible"), False
    except ipmi.IpmiError as exc:
        said, ok = str(exc), False
    with db.get() as conn:
        audit.record(conn, what, who=user, system={"id": entry["id"], "name": entry["name"]}, ok=ok, ip=client_ip(request),
                     detail=detail if ok else "{}: {}".format(detail, said))
    if ok:
        bmc.poll(entry["id"], force=refresh)       # gleich nachsehen; was der Server daraus macht, zeigt sich oft erst später
    return ok, said


def _back(system_id, anchor="schalten"):
    return RedirectResponse("/ipmi/{}#{}".format(system_id, anchor), status_code=303)


@router.get("/{system_id}/schalten")
def power_form(request: Request, system_id: int, aktion: str = "", error: str = None, status: int = 200):
    user, entry = _writer(request, system_id)
    if aktion not in entry["can"]["power"]:
        raise HTTPException(404, "error.404")
    return render(request, "ipmi_action.html", {"entry": entry, "action": aktion, "dangerous": aktion in DANGEROUS, "error": error},
                  status=status)


@router.post("/{system_id}/schalten")
def power_do(request: Request, system_id: int, aktion: str = Form(""), name: str = Form(""), csrf: str = Form("")):
    require_csrf(request, csrf)
    user, entry = _writer(request, system_id)
    if aktion not in entry["can"]["power"]:
        raise HTTPException(400, "error.400")
    if aktion in DANGEROUS and " ".join(name.split()).casefold() != entry["name"].casefold():
        return power_form(request, system_id, aktion, error="ipmi.act_name_wrong", status=400)      # nichts gesendet
    ok, said = _do(request, user, entry, "bmc_power", "power", aktion, action=aktion)
    if ok:
        flash(request, "ipmi.act_sent", action=tr(request, "ipmi.act_" + aktion))
    else:
        flash(request, "ipmi.act_failed", "error", reason=said)
    return _back(system_id)


@router.post("/{system_id}/start")
def boot_do(request: Request, system_id: int, geraet: str = Form(""), modus: str = Form("uefi"), csrf: str = Form("")):
    require_csrf(request, csrf)
    user, entry = _writer(request, system_id)
    if geraet not in ipmi.BOOT:
        raise HTTPException(400, "error.400")
    uefi = modus != "legacy"
    detail = geraet if geraet == "none" else "{} ({})".format(geraet, "UEFI" if uefi else "Legacy")
    ok, said = _do(request, user, entry, "bmc_boot", "boot", detail, device=geraet, uefi=uefi)
    if ok:
        flash(request, "ipmi.boot_done", device=tr(request, "ipmi.boot_" + geraet))
    else:
        flash(request, "ipmi.act_failed", "error", reason=said)
    return _back(system_id)


@router.post("/{system_id}/lampe")
def identify_do(request: Request, system_id: int, an: str = Form(""), csrf: str = Form("")):
    require_csrf(request, csrf)
    user, entry = _writer(request, system_id)
    on = an == "1"
    ok, said = _do(request, user, entry, "bmc_identify", "identify", "on" if on else "off", on=on)
    if ok:
        flash(request, "ipmi.led_done_on" if on else "ipmi.led_done_off")
    else:
        flash(request, "ipmi.act_failed", "error", reason=said)
    return _back(system_id)


@router.post("/{system_id}/luefter")
def fan_do(request: Request, system_id: int, modus: str = Form(""), csrf: str = Form("")):
    require_csrf(request, csrf)
    user, entry = _writer(request, system_id)
    if modus not in (entry["settings"].get("fan_modes") or []):
        raise HTTPException(400, "error.400")
    ok, said = _do(request, user, entry, "bmc_fan", "fan", modus, refresh=True, mode=modus)
    if ok:
        flash(request, "ipmi.fan_done", mode=tr(request, "ipmi.fan_" + modus))
    else:
        flash(request, "ipmi.act_failed", "error", reason=said)
    return _back(system_id, "einstellen")


@router.post("/{system_id}/stromausfall")
def policy_do(request: Request, system_id: int, verhalten: str = Form(""), csrf: str = Form("")):
    require_csrf(request, csrf)
    user, entry = _writer(request, system_id)
    if verhalten not in ipmi.POLICIES:
        raise HTTPException(400, "error.400")
    ok, said = _do(request, user, entry, "bmc_policy", "policy", verhalten, policy=verhalten)
    if ok:
        flash(request, "ipmi.policy_done", policy=tr(request, "ipmi.policy_" + verhalten.replace("-", "_")))
    else:
        flash(request, "ipmi.act_failed", "error", reason=said)
    return _back(system_id, "einstellen")


@router.post("/{system_id}/ereignisse-leeren")
def events_clear_do(request: Request, system_id: int, csrf: str = Form("")):
    require_csrf(request, csrf)
    user, entry = _writer(request, system_id)
    ok, said = _do(request, user, entry, "bmc_sel_clear", "sel_clear", "", refresh=True)
    if ok:
        flash(request, "ipmi.events_cleared")
    else:
        flash(request, "ipmi.act_failed", "error", reason=said)
    return _back(system_id, "ereignisse")


@router.post("/{system_id}/gehaeuse")
def rearm_do(request: Request, system_id: int, csrf: str = Form("")):
    require_csrf(request, csrf)
    user, entry = _writer(request, system_id)
    ok, said = _do(request, user, entry, "bmc_rearm", "rearm", "")
    if ok:
        flash(request, "ipmi.rearm_done")
    else:
        flash(request, "ipmi.act_failed", "error", reason=said)
    return _back(system_id)
