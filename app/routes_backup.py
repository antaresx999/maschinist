"""Sicherung und Wiederherstellung (nur Administratoren)."""
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse

from . import audit, backup, db
from .security import require_csrf, verify_password
from .web import client_ip, flash, render, require_admin, tr

router = APIRouter(prefix="/admin/sicherung")
HERE = "/admin/sicherung"


def back(url=HERE):
    return RedirectResponse(url, status_code=303)


def _password_ok(user, password):
    with db.get() as conn:
        row = conn.execute("SELECT password_hash FROM users WHERE id=?", (user["id"],)).fetchone()
    return bool(row) and verify_password(password or "", row["password_hash"])


def _page(request, status=200, **extra):
    st = backup.settings()
    with db.get() as conn:
        ctx = {"st": st, "state": backup.status(conn), "runs": backup.runs(conn)}
    ctx.update(has_passphrase=bool(st["passphrase"]), public_key=backup.public_key(), trusted=backup.trusted(),
               borg=backup.version(), remote=None, archives=None, scan=None, secret=None, error=None)
    try:
        ctx["remote"] = backup.parse_repo(st["repo"]) if st["repo"] else None
    except backup.Invalid:
        pass
    ctx.update(extra)
    return render(request, "admin_backup.html", ctx, status=status)


@router.get("")
def page(request: Request, archive: int = 0):
    require_admin(request)
    if archive:
        try:
            return _page(request, archives=backup.archives())
        except backup.BorgError as exc:
            return _page(request, error=str(exc))
    return _page(request)


@router.post("")
async def change(request: Request):
    form = await request.form()
    require_csrf(request, str(form.get("csrf", "")))
    user = require_admin(request)
    action, ip = form.get("action"), client_ip(request)

    def note(what, detail=""):
        with db.get() as conn:
            audit.record(conn, what, who=user, detail=detail, ip=ip)

    try:
        if action == "save":
            st = backup.update(form)
            note("backup_settings", st["repo"])
            flash(request, "bak.saved")
        elif action == "scan":
            return _page(request, scan=backup.scan_host(backup.settings()["repo"]))
        elif action == "trust":
            backup.trust([str(line) for line in form.getlist("line")])
            note("backup_host", ", ".join(k["fingerprint"] for k in backup.trusted()))
            flash(request, "bak.trusted")
        elif action == "check":
            backup.check()
            if backup.settings()["encryption"] == "none":
                flash(request, "bak.unencrypted", "error")
            else:
                flash(request, "bak.check_ok")
        elif action == "init":
            backup.init_repo()
            note("backup_init", backup.settings()["repo"])
            flash(request, "bak.init_ok")
        elif action == "run":
            with db.get() as conn:
                started = backup.start_in_background(conn, user)
            flash(request, "bak.started" if started else "bak.err_running", "ok" if started else "error")
        elif action == "secret":
            if not _password_ok(user, form.get("password")):
                flash(request, "account.wrong_password", "error")
            else:       # Passphrase und Schlüssel gehen nur in diese eine Antwort, nie in die Sitzung
                st = backup.settings()
                try:
                    key = backup.key_export() if st["repo"] and st["passphrase"] else ""
                except backup.BorgError:
                    key = ""
                note("backup_secret")
                return _page(request, secret={"passphrase": st["passphrase"], "key": key})
        else:
            raise HTTPException(400, "error.400")
    except backup.Invalid as exc:
        flash(request, exc.key, "error", **exc.kw)
    except backup.BorgError as exc:
        flash(request, "bak.err_borg", "error", reason=str(exc))
    return back()


@router.get("/wiederherstellen")
def restore_form(request: Request, archiv: str = ""):
    require_admin(request)
    return render(request, "admin_restore.html", {"archive": archiv})


@router.post("/wiederherstellen")
async def restore(request: Request):
    form = await request.form()
    require_csrf(request, str(form.get("csrf", "")))
    user = require_admin(request)
    archive = str(form.get("archive", ""))
    if not _password_ok(user, form.get("password")):
        return render(request, "admin_restore.html", {"archive": archive, "error": tr(request, "account.wrong_password")},
                      status=400)
    try:
        info = backup.restore(archive, user["id"], who=user["username"])
    except backup.Invalid as exc:
        return render(request, "admin_restore.html", {"archive": archive, "error": tr(request, exc.key, **exc.kw)}, status=400)
    except backup.BorgError as exc:
        return render(request, "admin_restore.html", {"archive": archive,
                                                      "error": tr(request, "bak.err_borg", reason=str(exc))}, status=400)
    # Benutzer und Passwörter sind jetzt die aus der Sicherung: neu anmelden
    request.session.clear()
    flash(request, "bak.restored", archive=archive, created=info.get("created", "?"))
    return back("/login")
