"""Modul Anwendungen: überwachen, schalten, Protokoll lesen. Anlegen und ändern dürfen nur Administratoren – ebenso
Konfigurationsdateien ansehen und schreiben und eigene Aktionen auslösen."""
import re
import time

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from starlette.concurrency import run_in_threadpool

from . import appfiles, apps, audit, charts, db, hosts, metrics, modules, ssh, systems, tasks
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


def _why(request, exc, what=""):
    """Der Grund eines gescheiterten Eingriffs in Worten. ``what``: '' für einen Dienst, '_file' für eine Datei,
    '_action' für eine Aktion – der Server führt je eine eigene Liste der Freigaben."""
    if exc.cause == "unlisted":
        return tr(request, "app.cause_unlisted" + what)
    if exc.cause in ("locked", "noaccess", "changed"):
        return tr(request, "app.cause_" + exc.cause)
    if exc.cause == "nofile":           # der Server sagt selbst, was mit der Datei ist
        return str(exc)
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
    if values is None and entry:        # Dateien und Aktionen stehen im Formular als Zeilen
        values = dict(entry, files="\n".join(f["path"] for f in apps.files(conn, entry["id"])),
                      actions="\n".join(a["name"] if a["label"] == a["name"] else "{} | {}".format(a["name"], a["label"]) for a in apps.actions(conn, entry["id"])))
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
        is_admin = user["role"] == "admin"      # Dateien und Aktionen sind Sache der Administratoren
        files, actions = (apps.files(conn, app_id), apps.actions(conn, app_id)) if is_admin else ([], [])
        rel = apps.releases(conn, entry["system_id"])
        runs = appfiles.recent(conn, app_id) if is_admin else []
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
        "files": files, "actions": actions, "rel": rel, "can_files": bool(host and host["can_files"]),
        "runs": runs, "can_long": bool(host and host["can_long"]), "PLACEHOLDER": apps.PLACEHOLDER,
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


# --------------------------------------------------------------------------- #
# Konfigurationsdateien und eigene Aktionen – nur Administratoren, und nur, was der Server freigibt
# --------------------------------------------------------------------------- #

def _admin_file(request, app_id, file_id):
    admin = require_admin(request)
    with db.get() as conn:
        entry = _load(conn, app_id)
        row = appfiles.get(conn, app_id, file_id)
    if not row:
        raise HTTPException(404, "error.404")
    return admin, entry, row


def _note(request, action, who, entry, detail, ok=True):
    with db.get() as conn:
        audit.record(conn, action, who=who, system={"id": entry["system_id"], "name": entry["system_name"]}, detail=detail, ok=ok, ip=client_ip(request))


@router.get("/{app_id}/datei/{file_id}")
def file_page(request: Request, app_id: int, file_id: int, fassung: int = 0):
    """Liest die Datei vom Server und zeigt sie zum Bearbeiten. ``fassung``: stattdessen eine frühere Fassung im Feld –
    sie zu speichern, spielt sie zurück. Das Lesen steht im Protokoll: Eine Konfigurationsdatei kann Passwörter enthalten."""
    admin, entry, row = _admin_file(request, app_id, file_id)
    current, error = None, ""
    try:
        current = appfiles.read(entry, row["path"])
    except ssh.SshError as exc:
        error = _why(request, exc, "_file")
    _note(request, "app_file_read", admin, entry, "{}: {}".format(entry["name"], row["path"]), ok=not error)
    shown, earlier, lost = current["text"] if current else None, None, False
    with db.get() as conn:
        if shown is not None:
            appfiles.remember(conn, file_id, shown, "found")
        history = appfiles.versions(conn, file_id)
        if fassung and shown is not None:
            earlier = next((v for v in history if v["id"] == fassung), None)
            text = appfiles.version_text(conn, file_id, fassung) if earlier else None
            lost, earlier = bool(earlier) and text is None, earlier if text is not None else None
            shown = text if text is not None else shown
    return render(request, "anwendung_datei.html", {
        "entry": entry, "row": row, "current": current, "text": shown, "error": error, "history": history, "earlier": earlier, "lost": lost,
        "binary": bool(current) and current["text"] is None, "size": size, "KEEP": appfiles.KEEP})


def _store(request, admin, entry, row, old, new, base, restart):
    """Schreibt die neue Fassung und startet auf Wunsch den Dienst neu. Kommt er nicht hoch, spielt Maschinist die alte
    Fassung zurück und startet ihn noch einmal. Gibt (Schlüssel der Meldung, Art, Angaben) zurück."""
    name = "{}: {}".format(entry["name"], row["path"])
    try:
        digest = appfiles.write(entry, row["path"], new, base)
    except ssh.SshError as exc:
        why = _why(request, exc, "_file")
        _note(request, "app_file_write", admin, entry, "{} – {}".format(name, why), ok=False)
        return "upd.failed", "error", {"reason": why}
    with db.get() as conn:
        appfiles.remember(conn, row["id"], new, "written", admin["username"])
    _note(request, "app_file_write", admin, entry, "{} ({} → {} Bytes)".format(name, len(old.encode("utf-8")), len(new.encode("utf-8"))))
    if not restart:
        return "app.file_written", "ok", {}

    def start():
        try:
            ok, detail = apps.act(entry, "restart")
        except ssh.SshError as exc:
            ok, detail = False, _why(request, exc)
        _note(request, "app_action", admin, entry, "restart {}{}".format(entry["name"], ": " + detail if detail and not ok else ""), ok=ok)
        return ok, detail

    ok, detail = start()
    if ok:
        return "app.file_restarted", "ok", {"name": entry["name"]}
    try:                                # der Rückweg: die alte Fassung wieder hin, dann noch einmal starten
        appfiles.write(entry, row["path"], old, digest)
    except ssh.SshError as exc:
        why = _why(request, exc, "_file")
        _note(request, "app_file_write", admin, entry, "{} – zurückspielen: {}".format(name, why), ok=False)
        return "app.file_stuck", "error", {"reason": detail or "–", "why": why}
    with db.get() as conn:
        appfiles.remember(conn, row["id"], old, "restored", admin["username"])
    _note(request, "app_file_write", admin, entry, "{} – alte Fassung zurückgespielt".format(name))
    up, _ = start()
    return ("app.file_rolled_back" if up else "app.file_rolled_down"), "error", {"reason": detail or "–"}


@router.post("/{app_id}/datei/{file_id}")
async def file_save(request: Request, app_id: int, file_id: int):
    """Zwei Schritte: zuerst der Vergleich mit der Fassung auf dem Server, dann – bestätigt – das Schreiben."""
    form = await request.form()
    require_csrf(request, str(form.get("csrf", "")))
    admin, entry, row = _admin_file(request, app_id, file_id)
    here = "/anwendungen/{}/datei/{}".format(app_id, file_id)
    base = str(form.get("base") or "")
    with db.get() as conn:
        old = appfiles.version_text(conn, file_id, digest=base) if re.fullmatch(r"[0-9a-f]{64}", base) else None
        host = hosts.state(conn, entry["system_id"])
    if old is None:                     # die Fassung, von der die Änderung ausging, kennt Maschinist nicht (mehr): neu lesen
        flash(request, "app.file_base_lost", "error")
        return RedirectResponse(here, status_code=303)
    new = appfiles.line_ends(str(form.get("content") or ""), old)
    if new == old:
        flash(request, "app.file_same")
        return RedirectResponse(here, status_code=303)
    if len(new.encode("utf-8")) > appfiles.SIZE_MAX or "\x00" in new:
        flash(request, "app.file_too_big", "error", n=appfiles.SIZE_MAX // 1024)
        return RedirectResponse(here, status_code=303)
    can_restart = bool(entry["unit"] and entry["released"] and host and host["can_apps"])
    if form.get("action") != "write":
        return render(request, "anwendung_datei_vergleich.html", {
            "entry": entry, "row": row, "diff": appfiles.diff(old, new, row["path"]), "content": new, "base": base, "can_restart": can_restart,
            "added": sum(1 for kind, _ in appfiles.diff(old, new, row["path"]) if kind == "add"),
            "removed": sum(1 for kind, _ in appfiles.diff(old, new, row["path"]) if kind == "del")})
    key, kind, kw = await run_in_threadpool(_store, request, admin, entry, row, old, new, base, can_restart and form.get("restart") == "1")
    await run_in_threadpool(apps.poll_system, entry["system_id"])
    flash(request, key, kind, **kw)
    return RedirectResponse(here, status_code=303)


def _admin_action(request, app_id, action_id):
    admin = require_admin(request)
    with db.get() as conn:
        entry = _load(conn, app_id)
        row = appfiles.action(conn, app_id, action_id)
        rel = apps.releases(conn, entry["system_id"])
    if not row:
        raise HTTPException(404, "error.404")
    return admin, entry, row, rel


@router.get("/{app_id}/aktion/{action_id}")
def custom_form(request: Request, app_id: int, action_id: int):
    """Zeigt vor dem Auslösen, welchen Befehl der Server unter diesem Namen führt."""
    admin, entry, row, rel = _admin_action(request, app_id, action_id)
    return render(request, "anwendung_aktion.html", {"entry": entry, "row": row, "command": rel["actions"].get(row["name"]), "result": None,
                                                     "PLACEHOLDER": apps.PLACEHOLDER})


@router.post("/{app_id}/aktion/{action_id}")
async def custom_do(request: Request, app_id: int, action_id: int):
    form = await request.form()
    require_csrf(request, str(form.get("csrf", "")))
    admin, entry, row, rel = _admin_action(request, app_id, action_id)
    if rel["actions"].get(row["name"]) == apps.PLACEHOLDER:       # die Zeile der Anleitung, unverändert kopiert: nichts gesendet
        flash(request, "app.placeholder_text", "error")
        return RedirectResponse("/anwendungen/{}#aktionen".format(app_id), status_code=303)
    with db.get() as conn:
        host = hosts.state(conn, entry["system_id"])
        # Kann der Server es, läuft die Aktion dort als eigener Lauf: Sie darf dauern, und ihre Ausgabe läuft im Browser mit.
        job_id = appfiles.start_run(conn, admin, entry, row) if host and host["can_long"] else None
    if job_id:
        return RedirectResponse("/anwendungen/{}/lauf/{}".format(app_id, job_id), status_code=303)
    code, output, error = None, "", ""
    try:
        code, output = await run_in_threadpool(appfiles.run_action, entry, row["name"])
    except ssh.SshError as exc:
        error = _why(request, exc, "_action")
    _note(request, "app_custom", admin, entry, "{} – {} ({}): {}".format(entry["name"], row["label"], row["name"], error or "Rückgabe {}".format(code)),
          ok=code == 0)
    await run_in_threadpool(apps.poll_system, entry["system_id"])
    return render(request, "anwendung_aktion.html", {"entry": entry, "row": row, "command": rel["actions"].get(row["name"]), "PLACEHOLDER": apps.PLACEHOLDER,
                                                     "result": {"code": code, "output": output, "error": error}})


@router.get("/{app_id}/lauf/{job_id}")
def run_page(request: Request, app_id: int, job_id: int):
    """Der Lauf einer Aktion mit seiner Ausgabe; solange er läuft, lädt sich die Seite alle paar Sekunden neu."""
    require_admin(request)
    with db.get() as conn:
        entry = _load(conn, app_id)
        job = tasks.job(conn, job_id)
    if not job or job["kind"] != appfiles.KIND or appfiles.json.loads(job["params"] or "{}").get("app_id") != app_id:
        raise HTTPException(404, "error.404")
    return render(request, "anwendung_lauf.html", {"entry": entry, "job": job, "busy": job["state"] in ("queued", "running"),
                                                   "timer": tasks.running()})


@router.post("/{app_id}/update-pruefen")
async def check_now(request: Request, app_id: int):
    """Fragt den Server jetzt, ob ein Update der Anwendung bereitsteht – über die Aktion, die die Anwendung dafür nennt."""
    form = await request.form()
    require_csrf(request, str(form.get("csrf", "")))
    admin = require_admin(request)
    with db.get() as conn:
        entry = _load(conn, app_id)
    if not entry["check_action"]:
        raise HTTPException(400, "error.400")
    with db.get() as conn:
        command = apps.releases(conn, entry["system_id"])["actions"].get(entry["check_action"])
    if command == apps.PLACEHOLDER:
        flash(request, "app.placeholder_text", "error")
        return RedirectResponse("/anwendungen/{}#aktionen".format(app_id), status_code=303)
    found = await run_in_threadpool(appfiles.check_update, app_id, admin)
    with db.get() as conn:
        entry = _load(conn, app_id)
    if found is None:
        flash(request, "upd.failed", "error", reason=entry["update_detail"] or "–")
    else:
        flash(request, "app.update_yes" if found else "app.update_no")
    return RedirectResponse("/anwendungen/{}#aktionen".format(app_id), status_code=303)
