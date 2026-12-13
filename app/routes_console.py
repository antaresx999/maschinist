"""Textkonsole: Seite, Öffnen und Trennen, die Ausgabe als Ereignisstrom und die Eingabe.

Die Konsole verlangt das Recht «schreiben» am Modul IPMI – auch zum Zusehen: Auf einer Konsole kann eine
angemeldete Sitzung offen stehen. Wer öffnet und trennt, steht im Protokoll; was getippt wird, nicht.
"""
import asyncio
import base64

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response, StreamingResponse

from . import audit, bmc, console, db, redfish
from .security import require_csrf
from .web import client_ip, flash, render, require_module, tr

router = APIRouter(prefix="/ipmi")

# xterm.js legt seine Farben und Masse als Stilangaben in die Seite; nur für diese eine Seite sind sie erlaubt.
# Skripte kommen weiterhin ausschliesslich vom eigenen Server.
CSP = ("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; "
       "frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
SIZES = ("80x24", "100x31", "132x43")
# Tasten, die der Browser gern für sich behält, als Knöpfe – in der Schreibweise, die ein BIOS über die serielle
# Konsole versteht (VT-UTF8: ESC und ein Zeichen).
KEYS = (("Esc", "\x1b"), ("Del", "\x1b-"), ("F2", "\x1b2"), ("F11", "\x1b!"), ("F12", "\x1b@"))
PING = 15       # Sekunden zwischen zwei Lebenszeichen an den Browser


def _writer(request, system_id):
    user = require_module(request, "ipmi", write=True)
    with db.get() as conn:
        entry = bmc.state(conn, system_id)
    if not entry:
        raise HTTPException(404, "error.404")
    return user, entry


def _rakp_on(entry):
    """Stand der Supermicro-Einstellung «SMC RAKP», wie er zuletzt gelesen wurde. Ist sie eingeschaltet, lehnt der BMC
    jede Anmeldung über IPMI ab."""
    return str(entry["settings"].get("smc_rakp") or "").lower() == "enabled"


def _here(system_id):
    return RedirectResponse("/ipmi/{}/konsole".format(system_id), status_code=303)


@router.get("/{system_id}/konsole")
def page(request: Request, system_id: int):
    user, entry = _writer(request, system_id)
    session = console.get(system_id)
    response = render(request, "ipmi_konsole.html", {
        "entry": entry, "session": session, "live": bool(session and not session.closed), "info": console.info(system_id),
        "sizes": SIZES, "keys": [(label, base64.b64encode(data.encode("ascii")).decode("ascii")) for label, data in KEYS],
        "rakp_on": _rakp_on(entry), "idle_minutes": console.IDLE // 60})
    response.headers["Content-Security-Policy"] = CSP
    return response


@router.get("/{system_id}/konsole/anleitung")
def guide(request: Request, system_id: int):
    """Was am Server einzustellen ist, damit die Konsole etwas zeigt – eine gewöhnliche Seite von Maschinist. Das
    Fenster der Konsole selbst zeigt nur die Konsole."""
    user, entry = _writer(request, system_id)
    return render(request, "ipmi_konsole_anleitung.html", {"entry": entry, "info": console.info(system_id),
                                                           "idle_minutes": console.IDLE // 60})


@router.post("/{system_id}/konsole")
def change(request: Request, system_id: int, csrf: str = Form(""), action: str = Form("")):
    require_csrf(request, csrf)
    user, entry = _writer(request, system_id)
    system = {"id": entry["id"], "name": entry["name"]}
    if action in ("start", "force"):
        if console.live(system_id):
            return _here(system_id)
        if _rakp_on(entry):
            # Die Einstellung liest Maschinist sonst nur alle paar Stunden. Vielleicht ist sie inzwischen ausgeschaltet:
            # nachsehen – über Redfish, also ohne einen Versuch über IPMI, den der BMC als Fehlversuch zählte.
            bmc.poll(system_id, force=True)
            with db.get() as conn:
                entry = bmc.state(conn, system_id) or entry
                if _rakp_on(entry):
                    audit.record(conn, "console_open", who=user, system=system, ok=False, detail="SMC RAKP", ip=client_ip(request))
            if _rakp_on(entry):
                flash(request, "con.rakp_on", "error")
                return _here(system_id)
        try:
            console.open(system_id, user["display_name"] or user["username"], force=action == "force")
            ok, detail = True, ""
        except console.ConsoleError as exc:
            ok, detail = False, exc.reason or exc.key
            key = "ipmi.cause_" + exc.cause if exc.cause else "ipmi.cause_silent" if "Unable to establish" in exc.reason else exc.key
            flash(request, "con.failed", "error", why=tr(request, key), reason=exc.reason or "–")
        with db.get() as conn:
            audit.record(conn, "console_open", who=user, system=system, ok=ok, detail=detail, ip=client_ip(request))
        return _here(system_id)
    if action == "stop":
        if console.close(system_id, by=user["display_name"] or user["username"]):
            with db.get() as conn:
                audit.record(conn, "console_close", who=user, system=system, ip=client_ip(request))
            flash(request, "con.closed")
        return _here(system_id)
    raise HTTPException(400, "error.400")


@router.get("/{system_id}/bild")
def graphical_ask(request: Request, system_id: int):
    """Die Konsole öffnet erst ein Knopfdruck (POST): Ein blosser Aufruf dieser Adresse löst am BMC nichts aus. Hierher
    kommt, wessen Browser den Knopf auf der Seite des Servers nicht in einem neuen Fenster abschicken mag."""
    user, entry = _writer(request, system_id)
    return render(request, "ipmi_bild.html", {"entry": entry, "url": "", "ask": True})


@router.post("/{system_id}/bild")
def graphical(request: Request, system_id: int, csrf: str = Form("")):
    """Grafische Konsole: Maschinist holt beim BMC die Adresse seiner Konsole – sie trägt einen Schlüssel für diese
    eine Sitzung – und schickt den Browser dorthin. Man steht ohne Anmeldung und ohne Umweg durch die Oberfläche des
    Herstellers in der Konsole. Bild, Tastatur und Maus laufen danach zwischen Browser und BMC."""
    require_csrf(request, csrf)
    user, entry = _writer(request, system_id)
    system = {"id": entry["id"], "name": entry["name"]}
    try:
        url, ok, detail = bmc.graphical_link(system_id), True, ""
    except bmc.NotPossible:
        url, ok, detail, why = "", False, "kein Zugang", tr(request, "con.err_no_access")
    except redfish.RedfishError as exc:
        url, ok, detail = "", False, str(exc)
        why = tr(request, "kvm.err_absent" if exc.cause == "absent" else "ipmi.cause_" + exc.cause if exc.cause else "kvm.err_other")
    with db.get() as conn:
        audit.record(conn, "kvm_open", who=user, system=system, ok=ok, detail=detail, ip=client_ip(request))
    if not ok:
        return render(request, "ipmi_bild.html", {"entry": entry, "url": "", "why": why, "reason": detail}, status=502)
    return render(request, "ipmi_bild.html", {"entry": entry, "url": url})


def _event(name, data="", event_id=None):
    head = "id: {}\n".format(event_id) if event_id is not None else ""
    return "{}event: {}\ndata: {}\n\n".format(head, name, data).encode("ascii")


@router.get("/{system_id}/konsole/strom")
async def stream(request: Request, system_id: int, sitzung: str = ""):
    """Die Ausgabe der Konsole als Ereignisstrom (Server-Sent Events): «daten» trägt ein Stück Ausgabe (Base64) und als
    Nummer die Stelle danach, «neu» heisst «Bildschirm leeren», «ende» schliesst den Strom. Verbindet sich der Browser
    nach einem Unterbruch neu, nennt er die letzte Nummer und bekommt nur, was ihm fehlt."""
    _writer(request, system_id)
    session = console.get(system_id)
    if not session or session.id != sitzung:
        raise HTTPException(404, "error.404")
    last = request.headers.get("last-event-id", "")
    offset = int(last) if last.isdigit() else None
    loop, wake = asyncio.get_running_loop(), asyncio.Event()

    def listener():
        loop.call_soon_threadsafe(wake.set)

    async def body():
        nonlocal offset
        session.add_listener(listener)
        try:
            yield b"retry: 2000\n\n"
            while True:
                wake.clear()                    # vor dem Lesen: Was danach kommt, weckt wieder
                data, offset, fresh = session.read_from(offset)
                if fresh:
                    yield _event("neu")
                if data:
                    yield _event("daten", base64.b64encode(data).decode("ascii"), offset)
                    continue                    # vielleicht ist noch mehr da
                if session.closed:
                    yield _event("ende", session.stopped_by and "getrennt" or "beendet")
                    return
                try:
                    await asyncio.wait_for(wake.wait(), PING)
                except asyncio.TimeoutError:
                    yield b": da\n\n"
        finally:
            session.remove_listener(listener)

    return StreamingResponse(body(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache, no-store", "X-Accel-Buffering": "no"})


@router.post("/{system_id}/konsole/eingabe")
async def typed(request: Request, system_id: int):
    """Was im Browser getippt wurde, als rohe Bytes. Gibt 204 zurück – oder 409, wenn die Konsole nicht mehr läuft."""
    require_csrf(request)
    _writer(request, system_id)
    data = await request.body()
    if len(data) > console.INPUT_MAX:
        raise HTTPException(413, "error.400")
    session = console.live(system_id)
    if not session or not session.write(data):
        return Response(status_code=409)
    return Response(status_code=204)
