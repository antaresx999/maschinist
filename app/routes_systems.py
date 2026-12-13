"""Systeme, Gruppen und Zugänge verwalten (nur Administratoren)."""
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse
from starlette.concurrency import run_in_threadpool

from . import audit, bmc, console, db, hosts, nas, notify, ssh, systems, updates
from .security import require_csrf
from .web import client_ip, flash, render, require_admin, tr

router = APIRouter(prefix="/admin/systeme")
HERE = "/admin/systeme"


def back(url=HERE):
    return RedirectResponse(url, status_code=303)


def _load(conn, system_id):
    row = systems.system(conn, system_id)
    if not row:
        raise HTTPException(404, "error.404")
    return row


def _form_page(request, conn, row, values=None, error=None, status=200):
    ssh_access = systems.accesses(conn, row["id"]).get("ssh") if row else None
    seen = (ssh_access["opts"].get("host_key_seen") if ssh_access else "") or ""
    trusted = (ssh_access["opts"].get("host_key") if ssh_access else "") or ""
    base = notify.settings(conn)["base_url"] or str(request.base_url).rstrip("/")
    ctx = {"edit": row, "values": values or row or {}, "groups": systems.groups(conn), "error": error,
           "ssh_public": ssh.public_key(conn) if row else "", "ssh_base": base,
           "ssh_seen": {"kind": seen.split(" ")[0], "print": ssh.fingerprint(seen)} if seen else None,
           "ssh_trusted": {"kind": trusted.split(" ")[0], "print": ssh.fingerprint(trusted)} if trusted else None,
           "ssh_state": hosts.state(conn, row["id"]) if ssh_access else None, "pflegen_hash": updates.script_hash(),
           "snmp_state": nas.state(conn, row["id"]) if row else None,
           "maintenance": (values or {}).get("maintenance_until", "") if values else systems.local_from_utc((row or {}).get("maintenance_until")),
           "accesses": systems.accesses(conn, row["id"]) if row else {}, "kinds": systems.KINDS}
    return render(request, "admin_system.html", ctx, status=status)


@router.get("")
def page(request: Request):
    require_admin(request)
    with db.get() as conn:
        ctx = {"blocks": systems.grouped(conn), "groups": systems.groups(conn), "counts": systems.counts(conn)}
    return render(request, "admin_systems.html", ctx)


@router.post("")
async def groups_change(request: Request):
    """Gruppen: anlegen, umbenennen, löschen."""
    form = await request.form()
    require_csrf(request, str(form.get("csrf", "")))
    admin = require_admin(request)
    action, name, ip = form.get("action"), str(form.get("name", "")), client_ip(request)
    try:
        with db.get() as conn:
            if action == "group_add":
                systems.add_group(conn, name)
                audit.record(conn, "group_created", who=admin, detail=" ".join(name.split()), ip=ip)
                flash(request, "sys.group_added")
                return back(HERE + "#gruppen")
            row = systems.group(conn, systems._int(form.get("group_id")) or 0)
            if not row:
                raise HTTPException(404, "error.404")
            if action == "group_rename":
                new = systems.rename_group(conn, row["id"], name)
                audit.record(conn, "group_saved", who=admin, detail="{} → {}".format(row["name"], new), ip=ip)
                flash(request, "sys.group_saved")
            elif action == "group_delete":
                systems.delete_group(conn, row["id"])
                audit.record(conn, "group_deleted", who=admin, detail=row["name"], ip=ip)
                flash(request, "sys.group_deleted", name=row["name"])
            else:
                raise HTTPException(400, "error.400")
    except systems.Invalid as exc:
        flash(request, exc.key, "error", **exc.kw)
    return back(HERE + "#gruppen")


@router.get("/neu")
def new_form(request: Request):
    require_admin(request)
    with db.get() as conn:
        return _form_page(request, conn, None)


@router.post("/neu")
async def new(request: Request):
    form = await request.form()
    require_csrf(request, str(form.get("csrf", "")))
    admin = require_admin(request)
    with db.get() as conn:
        try:
            system_id = systems.save_system(conn, None, form)
        except systems.Invalid as exc:
            return _form_page(request, conn, None, dict(form), tr(request, exc.key, **exc.kw), status=400)
        row = systems.system(conn, system_id)
        audit.record(conn, "system_created", who=admin, system=row, detail=row["address"], ip=client_ip(request))
    flash(request, "sys.created", name=row["name"])
    return back("{}/{}".format(HERE, system_id))      # weiter zum System: Dort werden die Zugänge eingetragen


@router.get("/{system_id}")
def edit_form(request: Request, system_id: int):
    require_admin(request)
    with db.get() as conn:
        return _form_page(request, conn, _load(conn, system_id))


def _ssh_step(request, admin, system_id, action, shown, ip):
    """Die Schritte nach dem Speichern eines SSH-Zugangs: den Schlüssel des Servers abrufen, ihn bestätigen, die
    Verbindung prüfen. Was ins Netz geht, läuft ohne offene Verbindung zur Datenbank."""
    here = "{}/{}#zugang-ssh".format(HERE, system_id)
    with db.get() as conn:
        row = _load(conn, system_id)
        access = systems.accesses(conn, system_id).get("ssh")
    if not access:
        raise HTTPException(404, "error.404")
    if action == "ssh_scan":
        try:
            key = ssh.scan(access["address"], access["port"] or 22)
        except ssh.SshError as exc:
            flash(request, "sys.ssh_scan_failed", "error", reason=str(exc))
            return back(here)
        with db.get() as conn:
            systems.set_option(conn, system_id, "ssh", host_key_seen=key)
        flash(request, "sys.ssh_scanned")
        return back(here)
    if action == "ssh_trust":
        seen = access["opts"].get("host_key_seen") or ""
        # bestätigt wird genau der Fingerabdruck, der auf der Seite stand – nicht einer, der inzwischen neu abgerufen wurde
        if not seen or not shown or ssh.fingerprint(seen) != shown:
            flash(request, "sys.ssh_trust_stale", "error")
            return back(here)
        with db.get() as conn:
            systems.set_option(conn, system_id, "ssh", host_key=seen, host_key_seen=None)
            audit.record(conn, "ssh_trusted", who=admin, system=row, detail=shown, ip=ip)
    answered = hosts.poll(system_id, force=True)        # nach dem Bestätigen und auf «Verbindung prüfen»
    with db.get() as conn:
        state = hosts.state(conn, system_id)
    if answered:
        flash(request, "sys.ssh_works")
    elif answered is None:
        flash(request, "host.busy", "error")
    else:
        why = tr(request, "host.cause_" + state["cause"]) if state and state["cause"] else ""
        flash(request, "sys.ssh_fails", "error", why=why, reason=(state or {}).get("error") or "–")
    return back(here)


@router.post("/{system_id}")
async def edit(request: Request, system_id: int):
    form = await request.form()
    require_csrf(request, str(form.get("csrf", "")))
    admin = require_admin(request)
    action, kind, ip = form.get("action"), str(form.get("kind", "")), client_ip(request)
    here = "{}/{}".format(HERE, system_id)
    if action in ("ssh_scan", "ssh_trust", "ssh_test"):
        return await run_in_threadpool(_ssh_step, request, admin, system_id, action, str(form.get("fingerprint", "")), ip)
    if action == "snmp_test":                           # «Verbindung prüfen»: ohne offene Verbindung zur Datenbank
        with db.get() as conn:
            _load(conn, system_id)
        answered = await run_in_threadpool(nas.poll, system_id, True)
        with db.get() as conn:
            state = nas.state(conn, system_id)
        if answered:
            flash(request, "sys.snmp_works")
        elif answered is None:
            flash(request, "host.busy", "error")
        else:
            why = tr(request, "nas.cause_" + state["cause"]) if state and state["cause"] else ""
            flash(request, "sys.snmp_fails", "error", why=why, reason=(state or {}).get("error") or "–")
        return back(here + "#zugang-snmp")
    with db.get() as conn:
        row = _load(conn, system_id)
        try:
            if action == "save":
                systems.save_system(conn, system_id, form)
                audit.record(conn, "system_saved", who=admin, system=systems.system(conn, system_id), ip=ip)
                flash(request, "sys.saved", name=systems.system(conn, system_id)["name"])
                return back()
            if action == "access_save":
                systems.save_access(conn, system_id, kind, form)
                # ins Protokoll gehen Art, Adresse und Name – nie das Passwort
                audit.record(conn, "access_saved", who=admin, system=row, ip=ip, detail="{} {}@{}".format(
                    kind, str(form.get("username", "")).strip(), systems.clean_address(form.get("address"))))
                flash(request, "sys.access_saved")
                return back(here + "#zugang-" + kind)
            if action == "access_delete":
                if systems.delete_access(conn, system_id, kind):
                    if kind == "bmc":
                        bmc.forget(conn, system_id)
                    if kind == "ssh":
                        hosts.forget(conn, system_id)
                    if kind == "snmp":
                        nas.forget(conn, system_id)
                    audit.record(conn, "access_deleted", who=admin, system=row, detail=kind, ip=ip)
                    flash(request, "sys.access_deleted")
                return back(here + "#zugang-" + kind)
            if action == "delete":
                systems.delete_system(conn, system_id)
                console.forget(system_id)
                audit.record(conn, "system_deleted", who=admin, system=row, ip=ip)
                flash(request, "sys.deleted", name=row["name"])
                return back()
        except systems.Invalid as exc:
            if action == "save":
                return _form_page(request, conn, row, dict(form), tr(request, exc.key, **exc.kw), status=400)
            flash(request, exc.key, "error", **exc.kw)
            return back(here + ("#zugang-" + kind if kind in systems.KINDS else ""))
    raise HTTPException(400, "error.400")
