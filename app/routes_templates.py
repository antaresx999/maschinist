"""Vorlagen für Anwendungen: ansehen, anlegen, anwenden, als Datei aus- und einlesen. Alles nur für Administratoren –
eine Vorlage nennt Adressen, die Maschinist aufruft, und aus ihr entstehen Anwendungen."""
from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from . import apps, apptemplates, audit, db, systems
from .security import require_csrf
from .web import client_ip, flash, lang_of, render, require_admin, tr

router = APIRouter(prefix="/anwendungen/vorlagen")
EMPTY_ROWS = 3          # so viele leere Zeilen für neue Parameter zeigt das Formular


def _load(conn, request, ref, own=False):
    template = apptemplates.get(conn, ref, lang_of(request))
    if not template or (own and template["shipped"]):
        raise HTTPException(404, "error.404")
    return template


def _systems(conn):
    return [s for block in systems.grouped(conn) for s in block["systems"]]


@router.get("")
def overview(request: Request):
    require_admin(request)
    with db.get() as conn:
        own = apptemplates.own(conn)
    return render(request, "vorlagen.html", {"own": own, "shipped": apptemplates.shipped(lang_of(request)), "FILE_MAX": apptemplates.FILE_MAX // 1024})


def _rows(values):
    """Die Parameter fürs Formular: die vorhandenen und ein paar leere Zeilen, höchstens ``PARAMS_MAX``."""
    params = list(values.get("params") or [])
    blank = {"key": "", "label": "", "default": "", "hint": ""}
    return (params + [blank] * EMPTY_ROWS)[:apptemplates.PARAMS_MAX]


def _from_form(form):
    data = {field: str(form.get(field) or "") for field in apptemplates.TEXTS}
    data["verify"] = form.get("verify") == "1"
    data["params"] = [{part: str(form.get("p_{}_{}".format(part, i)) or "") for part in ("key", "label", "default", "hint")}
                      for i in range(apptemplates.PARAMS_MAX)]
    data["params"] = [p for p in data["params"] if p["key"].strip()]
    data["files"], data["actions"] = str(form.get("files") or ""), str(form.get("actions") or "")
    return data


def _lines(values):
    """Dateien und Aktionen fürs Formular: als Zeilen – so, wie sie auch im Formular einer Anwendung stehen."""
    files, actions = values.get("files") or "", values.get("actions") or ""
    if isinstance(files, list):
        files = "\n".join(files)
    if isinstance(actions, list):
        actions = "\n".join(a["name"] if a["label"] == a["name"] else "{} | {}".format(a["name"], a["label"]) for a in actions)
    return dict(values, files=files, actions=actions)


def _form(request, template, values, error=None, status=200):
    values = _lines(values)
    return render(request, "vorlage_form.html", {"edit": template, "v": values, "rows": _rows(values), "error": error,
                                                 "builtin": apptemplates.BUILTIN}, status=status)


@router.get("/neu")
def new(request: Request, aus: int = 0, von: str = ""):
    """Eine neue Vorlage – leer, aus einer Anwendung (``aus``) oder als Kopie einer anderen Vorlage (``von``)."""
    require_admin(request)
    values = {"verify": True, "params": []}
    with db.get() as conn:
        if aus:
            entry = apps.get(conn, aus)
            if not entry:
                raise HTTPException(404, "error.404")
            values = apptemplates.from_app(conn, entry)
        elif von:
            values = dict(_load(conn, request, von))
        if aus or von:
            values["name"] = apptemplates.free_name(conn, values["name"])
    return _form(request, None, values)


@router.post("/neu")
async def create(request: Request):
    form = await request.form()
    require_csrf(request, str(form.get("csrf", "")))
    admin = require_admin(request)
    data = _from_form(form)
    with db.get() as conn:
        try:
            template_id = apptemplates.save(conn, None, data)
        except apptemplates.Invalid as exc:
            return _form(request, None, data, tr(request, exc.key, **exc.kw), status=400)
        audit.record(conn, "template_saved", who=admin, detail=apptemplates.get(conn, template_id)["name"], ip=client_ip(request))
    flash(request, "tpl.saved")
    return RedirectResponse("/anwendungen/vorlagen", status_code=303)


@router.post("/einlesen")
async def upload(request: Request):
    """Liest eine Vorlage aus einer Datei. Sie wird geprüft wie eine von Hand angelegte; gibt es ihren Namen schon,
    bekommt sie eine Nummer dahinter."""
    form = await request.form()
    require_csrf(request, str(form.get("csrf", "")))
    admin = require_admin(request)
    datei = form.get("datei")
    raw = await datei.read(apptemplates.FILE_MAX + 1) if hasattr(datei, "read") else b""
    with db.get() as conn:
        try:
            if not raw:
                raise apptemplates.Invalid("tpl.err_nofile")
            data = apptemplates.load(raw, lang_of(request))
            data["name"] = apptemplates.free_name(conn, data["name"])
            template_id = apptemplates.save(conn, None, data)
        except apptemplates.Invalid as exc:
            flash(request, exc.key, "error", **exc.kw)
            return RedirectResponse("/anwendungen/vorlagen", status_code=303)
        audit.record(conn, "template_imported", who=admin, detail=data["name"], ip=client_ip(request))
    flash(request, "tpl.imported", name=data["name"])
    return RedirectResponse("/anwendungen/vorlagen/{}/anwenden".format(template_id), status_code=303)


@router.get("/{ref}/datei")
def download(request: Request, ref: str):
    require_admin(request)
    with db.get() as conn:
        template = _load(conn, request, ref)
    return Response(apptemplates.dump(template), media_type="application/json; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="{}"'.format(apptemplates.file_name(template))})


@router.get("/{ref}/bearbeiten")
def edit(request: Request, ref: str):
    require_admin(request)
    with db.get() as conn:
        template = _load(conn, request, ref, own=True)
    return _form(request, template, template)


@router.post("/{ref}/bearbeiten")
async def change(request: Request, ref: str):
    form = await request.form()
    require_csrf(request, str(form.get("csrf", "")))
    admin = require_admin(request)
    with db.get() as conn:
        template = _load(conn, request, ref, own=True)
        if form.get("action") == "delete":
            apptemplates.delete(conn, template["id"])
            audit.record(conn, "template_deleted", who=admin, detail=template["name"], ip=client_ip(request))
            flash(request, "tpl.deleted", name=template["name"])
            return RedirectResponse("/anwendungen/vorlagen", status_code=303)
        data = _from_form(form)
        try:
            apptemplates.save(conn, template["id"], data)
        except apptemplates.Invalid as exc:
            return _form(request, template, data, tr(request, exc.key, **exc.kw), status=400)
        audit.record(conn, "template_saved", who=admin, detail=apptemplates.get(conn, template["id"])["name"], ip=client_ip(request))
    flash(request, "tpl.saved")
    return RedirectResponse("/anwendungen/vorlagen", status_code=303)


def _apply_form(request, conn, template, values, error=None, status=200):
    return render(request, "vorlage_anwenden.html", {"tpl": template, "v": values, "systems": _systems(conn), "error": error}, status=status)


@router.get("/{ref}/anwenden")
def apply_form(request: Request, ref: str, system: int = 0):
    require_admin(request)
    with db.get() as conn:
        template = _load(conn, request, ref)
        values = {"system_id": system}
        values.update({"p_" + p["key"]: p["default"] for p in template["params"]})
        return _apply_form(request, conn, template, values)


@router.post("/{ref}/anwenden")
async def apply(request: Request, ref: str):
    """Legt aus der Vorlage eine Anwendung an – mit denselben Prüfungen wie von Hand – und prüft sie gleich."""
    form = await request.form()
    require_csrf(request, str(form.get("csrf", "")))
    admin = require_admin(request)
    with db.get() as conn:
        template = _load(conn, request, ref)
        try:
            app_id = apptemplates.apply(conn, template, form)
        except apptemplates.Invalid as exc:
            return _apply_form(request, conn, template, dict(form), tr(request, exc.key, **exc.kw), status=400)
        entry = apps.get(conn, app_id)
        audit.record(conn, "app_saved", who=admin, system={"id": entry["system_id"], "name": entry["system_name"]},
                     detail="{} ({})".format(entry["name"], template["name"]), ip=client_ip(request))
    await run_in_threadpool(apps.poll_system, entry["system_id"])      # im eigenen Faden: Der Dienst antwortet währenddessen weiter
    flash(request, "tpl.applied", name=entry["name"])
    return RedirectResponse("/anwendungen/{}".format(app_id), status_code=303)
