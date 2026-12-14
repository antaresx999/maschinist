"""Seiten des Gerüsts: Anmeldung, Dashboard, Module, eigenes Konto, Benutzerverwaltung."""
import re
import time

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from . import audit, backup, board, config, db, i18n, modules, systems, totp
from .security import (DUMMY_HASH, code_limiter, hash_password, login_limiter, require_csrf, verify_password)
from .web import (client_ip, current_user, flash, lang_of, render, require_admin, require_module,
                  require_user, sign_in, tr)

router = APIRouter()

USERNAME = re.compile(r"[A-Za-z0-9._@_\-]{2,40}")


def back(url):
    return RedirectResponse(url, status_code=303)


def _safe_next(url):
    return url if url and url.startswith("/") and not url.startswith("//") and "\\" not in url else "/"


# --------------------------------------------------------------------------- #
# Anmeldung und Sprache
# --------------------------------------------------------------------------- #

@router.get("/login")
def login_form(request: Request, next: str = "/"):
    if current_user(request):
        return back(_safe_next(next))
    return render(request, "login.html", {"next": _safe_next(next)})


@router.post("/login")
def login(request: Request, username: str = Form(""), password: str = Form(""), next: str = Form("/"),
          csrf: str = Form("")):
    require_csrf(request, csrf)
    next = _safe_next(next)
    if not login_limiter.allow(client_ip(request)):
        return render(request, "login.html", {"next": next, "error": "login.throttled"}, status=429)
    with db.get() as conn:
        user = db.one(conn, "SELECT * FROM users WHERE username=? AND active=1", (username.strip(),))
        if not verify_password(password, user["password_hash"] if user else DUMMY_HASH) or not user:
            audit.record(conn, "login_failed", who=username.strip()[:40], ok=False, ip=client_ip(request))
            return render(request, "login.html", {"next": next, "error": "login.error", "username": username},
                          status=401)
        if user["totp_on"]:      # das Passwort stimmt – angemeldet ist erst, wer auch den Code kennt
            request.session.clear()
            request.session["pending"] = {"uid": user["id"], "epoch": user["session_epoch"], "at": int(time.time()), "next": next}
            return back("/login/code")
        conn.execute("UPDATE users SET last_login=datetime('now') WHERE id=?", (user["id"],))
        audit.record(conn, "login", who=user, ip=client_ip(request))
    sign_in(request, user)
    return back(next)


PENDING_SECONDS = 600


def _pending(request):
    """Wer das Passwort schon richtig eingegeben hat und noch den Code schuldet – höchstens zehn Minuten lang."""
    pending = request.session.get("pending")
    if not isinstance(pending, dict) or time.time() - pending.get("at", 0) > PENDING_SECONDS:
        request.session.pop("pending", None)
        return None
    return pending


@router.get("/login/code")
def login_code_form(request: Request):
    if current_user(request):
        return back("/")
    if not _pending(request):
        return back("/login")
    return render(request, "login_code.html")


@router.post("/login/code")
def login_code(request: Request, code: str = Form(""), csrf: str = Form("")):
    require_csrf(request, csrf)
    pending = _pending(request)
    if not pending:
        return back("/login")
    # Gedrosselt wird hier je Konto, nicht je Adresse: Wer so weit kommt, kennt das Passwort schon.
    if not code_limiter.allow(pending["uid"]):
        return render(request, "login_code.html", {"error": "login.throttled"}, status=429)
    with db.get() as conn:
        user = db.one(conn, "SELECT * FROM users WHERE id=? AND active=1 AND session_epoch=? AND totp_on=1",
                      (pending["uid"], pending["epoch"]))
        if not user:
            request.session.pop("pending", None)
            return back("/login")
        result = totp.check(conn, user, code)
        if not result:
            audit.record(conn, "login_code_failed", who=user, ok=False, ip=client_ip(request))
            return render(request, "login_code.html", {"error": "login.code_wrong"}, status=401)
        conn.execute("UPDATE users SET last_login=datetime('now') WHERE id=?", (user["id"],))
        audit.record(conn, "login", who=user, ip=client_ip(request))
    code_limiter.hits.pop(user["id"], None)
    sign_in(request, user)
    if result[0] == "recovery":
        flash(request, "login.recovery_used", "error" if result[1] < 3 else "ok", n=result[1])
    return back(_safe_next(pending.get("next")))


@router.post("/logout")
def logout(request: Request, csrf: str = Form("")):
    require_csrf(request, csrf)
    request.session.clear()
    return back("/login")


@router.post("/sprache")
def set_language(request: Request, lang: str = Form(""), next: str = Form("/"), csrf: str = Form("")):
    require_csrf(request, csrf)
    resp = back(_safe_next(next))
    if lang in i18n.LANGS:
        user = current_user(request)
        if user:
            with db.get() as conn:
                conn.execute("UPDATE users SET lang=? WHERE id=?", (lang, user["id"]))
        resp.set_cookie("lang", lang, max_age=365 * 86400, samesite="lax", secure=config.COOKIE_SECURE,
                        httponly=True)
    return resp


# --------------------------------------------------------------------------- #
# Dashboard und Module
# --------------------------------------------------------------------------- #

@router.get("/")
def dashboard(request: Request):
    user = require_user(request)
    with db.get() as conn:
        tiles = [{"module": m, "level": user["rights"][m["key"]],
                  "figures": modules.summary(conn, user, m["key"], lambda key, **kw: tr(request, key, **kw))}
                 for m in modules.visible(user["rights"])]
        is_admin = user["role"] == "admin"
        backup_state = backup.status(conn) if is_admin else None
        counts = systems.counts(conn) if is_admin else None
        overview = board.build(conn, user, lambda key, **kw: tr(request, key, **kw))
    return render(request, "dashboard.html", {"tiles": tiles, "backup_state": backup_state, "counts": counts, "board": overview,
                                              "is_admin": is_admin})


def _module_page(key):
    def page(request: Request):
        user = require_module(request, key)
        return render(request, "module.html", {"module": modules.BY_KEY[key], "level": user["rights"][key]})
    return page


# Solange ein Modul nicht gebaut ist, zeigt seine Adresse, was kommt.
for _m in modules.MODULES:
    if _m.get("built"):
        continue
    router.add_api_route(_m["path"], _module_page(_m["key"]), methods=["GET"], name="modul_" + _m["key"])


# --------------------------------------------------------------------------- #
# Eigenes Konto
# --------------------------------------------------------------------------- #

def _totp_row(conn, user):
    return db.one(conn, "SELECT id, username, password_hash, totp_secret, totp_on, totp_step FROM users WHERE id=?", (user["id"],))


@router.get("/konto")
def account(request: Request):
    user = require_user(request)
    with db.get() as conn:
        row = _totp_row(conn, user)
        left = conn.execute("SELECT COUNT(*) FROM recovery_codes WHERE user_id=? AND used_at IS NULL", (user["id"],)).fetchone()[0]
    return render(request, "account.html", {"totp_pending": bool(row["totp_secret"]) and not row["totp_on"], "codes_left": left})


@router.get("/konto/zweiter-faktor")
def totp_setup_form(request: Request, error: str = None, status: int = 200):
    """Einrichten, zweiter Schritt: QR-Code scannen und mit einem Code bestätigen."""
    user = require_user(request)
    with db.get() as conn:
        row = _totp_row(conn, user)
    if row["totp_on"] or not row["totp_secret"]:
        return back("/konto")
    address = totp.uri(row["totp_secret"], row["username"], config.SITE_NAME)
    return render(request, "konto_faktor.html", {"qr": totp.qr_data_uri(address), "secret": totp.grouped(row["totp_secret"]),
                                                 "error": error}, status=status)


@router.post("/konto/zweiter-faktor")
def totp_setup(request: Request, code: str = Form(""), csrf: str = Form("")):
    require_csrf(request, csrf)
    user = require_user(request)
    with db.get() as conn:
        row = _totp_row(conn, user)
        if row["totp_on"] or not row["totp_secret"]:
            return back("/konto")
        step = totp.verify(row["totp_secret"], code)
        if step:
            conn.execute("UPDATE users SET totp_on=1, totp_step=? WHERE id=?", (step, user["id"]))
            audit.record(conn, "totp_on", who=user, ip=client_ip(request))
            codes = totp.store_recovery_codes(conn, user["id"])
    if not step:
        return totp_setup_form(request, error="account.totp_wrong", status=400)
    request.scope.pop("_user", None)      # die Seite soll den neuen Stand zeigen
    return render(request, "konto_codes.html", {"codes": codes, "fresh": True})


@router.post("/konto")
def account_save(request: Request, action: str = Form(""), display_name: str = Form(""), lang: str = Form(""),
                 current: str = Form(""), password: str = Form(""), repeat: str = Form(""), code: str = Form(""),
                 csrf: str = Form("")):
    require_csrf(request, csrf)
    user = require_user(request)
    if action in ("totp_start", "totp_off", "totp_codes"):      # alles am zweiten Faktor verlangt das Passwort
        with db.get() as conn:
            row = _totp_row(conn, user)
            if not verify_password(current, row["password_hash"]):
                flash(request, "account.wrong_password", "error")
                return back("/konto")
            if action == "totp_start" and not row["totp_on"]:
                conn.execute("UPDATE users SET totp_secret=?, totp_step=0 WHERE id=?", (totp.new_secret(), user["id"]))
                return back("/konto/zweiter-faktor")
            if action == "totp_off" and row["totp_on"]:
                if not code_limiter.allow(user["id"]):
                    flash(request, "login.throttled", "error")
                elif not totp.check(conn, row, code):
                    flash(request, "login.code_wrong", "error")
                else:
                    totp.switch_off(conn, user["id"])
                    audit.record(conn, "totp_off", who=user, ip=client_ip(request))
                    flash(request, "account.totp_off_done")
            elif action == "totp_codes" and row["totp_on"]:
                return render(request, "konto_codes.html", {"codes": totp.store_recovery_codes(conn, user["id"]), "fresh": False})
        return back("/konto")
    with db.get() as conn:
        if action == "profile":
            lang = lang if lang in i18n.LANGS else ""
            conn.execute("UPDATE users SET display_name=?, lang=? WHERE id=?",
                         (display_name.strip()[:80], lang, user["id"]))
            # Die Meldung soll schon in der neu gewählten Sprache erscheinen
            request.scope["_lang"] = lang or lang_of(request)
            flash(request, "account.saved")
        elif action == "password":
            row = db.one(conn, "SELECT password_hash, session_epoch FROM users WHERE id=?", (user["id"],))
            if not verify_password(current, row["password_hash"]):
                flash(request, "account.wrong_password", "error")
            elif len(password) < config.PASSWORD_MIN:
                flash(request, "error.password_short", "error", n=config.PASSWORD_MIN)
            elif password != repeat:
                flash(request, "account.mismatch", "error")
            else:
                epoch = row["session_epoch"] + 1
                conn.execute("UPDATE users SET password_hash=?, session_epoch=? WHERE id=?",
                             (hash_password(password), epoch, user["id"]))
                request.session["epoch"] = epoch  # diese Sitzung bleibt, alle anderen enden
                audit.record(conn, "password_changed", who=user, ip=client_ip(request))
                flash(request, "account.password_changed")
    return back("/konto")


# --------------------------------------------------------------------------- #
# Benutzerverwaltung (nur Administratoren)
# --------------------------------------------------------------------------- #

def _rights_from_form(form):
    rights = {}
    for key in modules.KEYS:
        try:
            rights[key] = int(form.get("right_" + key, 0))
        except (TypeError, ValueError):
            rights[key] = modules.NONE
    return rights


def _other_admins(conn, user_id):
    return conn.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1 AND id<>?",
                        (user_id,)).fetchone()[0]


@router.get("/admin/benutzer")
def users_list(request: Request):
    require_admin(request)
    with db.get() as conn:
        users = db.all_(conn, "SELECT u.*, (SELECT COUNT(*) FROM user_rights r WHERE r.user_id=u.id) AS n_rights "
                              "FROM users u ORDER BY u.username COLLATE NOCASE")
    return render(request, "admin_users.html", {"users": users, "n_modules": len(modules.MODULES)})


@router.get("/admin/benutzer/neu")
def user_new_form(request: Request):
    require_admin(request)
    return render(request, "admin_user.html", {"edit": None, "rights": {}, "modules": modules.MODULES})


@router.post("/admin/benutzer/neu")
async def user_new(request: Request):
    form = await request.form()
    require_csrf(request, form.get("csrf", ""))
    admin = require_admin(request)
    username = str(form.get("username", "")).strip()
    password = str(form.get("password", ""))
    role = "admin" if form.get("role") == "admin" else "user"
    lang = form.get("lang") if form.get("lang") in i18n.LANGS else ""
    error = None
    if not USERNAME.fullmatch(username):
        error = ("users.invalid_name", {})
    elif len(password) < config.PASSWORD_MIN:
        error = ("error.password_short", {"n": config.PASSWORD_MIN})
    else:
        with db.get() as conn:
            if db.one(conn, "SELECT id FROM users WHERE username=?", (username,)):
                error = ("users.exists", {"name": username})
            else:
                cur = conn.execute(
                    "INSERT INTO users (username, display_name, password_hash, role, lang) VALUES (?,?,?,?,?)",
                    (username, str(form.get("display_name", "")).strip()[:80], hash_password(password), role, lang))
                modules.set_rights(conn, cur.lastrowid, _rights_from_form(form))
                audit.record(conn, "user_created", who=admin, detail="{} ({})".format(username, role), ip=client_ip(request))
    if error:
        flash(request, error[0], "error", **error[1])
        return back("/admin/benutzer/neu")
    flash(request, "users.created", name=username)
    return back("/admin/benutzer")


def _load_user(conn, user_id):
    row = db.one(conn, "SELECT * FROM users WHERE id=?", (user_id,))
    if not row:
        raise HTTPException(404, "error.404")
    return row


@router.get("/admin/benutzer/{user_id}")
def user_edit_form(request: Request, user_id: int):
    require_admin(request)
    with db.get() as conn:
        row = _load_user(conn, user_id)
        rights = {r["module"]: r["level"] for r in
                  db.all_(conn, "SELECT module, level FROM user_rights WHERE user_id=?", (user_id,))}
    return render(request, "admin_user.html", {"edit": row, "rights": rights, "modules": modules.MODULES})


@router.post("/admin/benutzer/{user_id}")
async def user_edit(request: Request, user_id: int):
    form = await request.form()
    require_csrf(request, form.get("csrf", ""))
    admin = require_admin(request)
    action = form.get("action", "")
    here = "/admin/benutzer/{}".format(user_id)
    with db.get() as conn:
        row = _load_user(conn, user_id)
        is_self = row["id"] == admin["id"]
        if action == "save":
            role = "admin" if form.get("role") == "admin" else "user"
            active = 1 if form.get("active") == "1" else 0
            loses_admin = row["role"] == "admin" and row["active"] and (role != "admin" or not active)
            if loses_admin and is_self:
                flash(request, "users.not_self", "error")
                return back(here)
            if loses_admin and not _other_admins(conn, user_id):
                flash(request, "users.last_admin", "error")
                return back(here)
            lang = form.get("lang") if form.get("lang") in i18n.LANGS else ""
            # Sperren beendet auch laufende Sitzungen
            epoch = row["session_epoch"] + (1 if row["active"] and not active else 0)
            conn.execute("UPDATE users SET display_name=?, role=?, lang=?, active=?, session_epoch=? WHERE id=?",
                         (str(form.get("display_name", "")).strip()[:80], role, lang, active, epoch, user_id))
            modules.set_rights(conn, user_id, _rights_from_form(form))
            rights = ", ".join("{}={}".format(k, v) for k, v in _rights_from_form(form).items() if v)
            audit.record(conn, "user_saved", who=admin, ip=client_ip(request), detail="{} ({}{}){}".format(
                row["username"], role, "" if active else ", gesperrt", ": " + rights if rights and role != "admin" else ""))
            flash(request, "users.saved", name=row["username"])
            return back("/admin/benutzer")
        if action == "password":
            password = str(form.get("password", ""))
            if len(password) < config.PASSWORD_MIN:
                flash(request, "error.password_short", "error", n=config.PASSWORD_MIN)
                return back(here)
            epoch = row["session_epoch"] + 1
            conn.execute("UPDATE users SET password_hash=?, session_epoch=? WHERE id=?",
                         (hash_password(password), epoch, user_id))
            if is_self:
                request.session["epoch"] = epoch
            audit.record(conn, "user_password", who=admin, detail=row["username"], ip=client_ip(request))
            flash(request, "users.password_set", name=row["username"])
            return back(here)
        if action == "totp_reset":      # das Gerät ist weg: Die Person meldet sich wieder nur mit dem Passwort an
            totp.switch_off(conn, user_id)
            audit.record(conn, "user_totp_reset", who=admin, detail=row["username"], ip=client_ip(request))
            flash(request, "users.totp_reset_done", name=row["username"])
            return back(here)
        if action == "delete":
            if is_self:
                flash(request, "users.not_self", "error")
                return back(here)
            if row["role"] == "admin" and row["active"] and not _other_admins(conn, user_id):
                flash(request, "users.last_admin", "error")
                return back(here)
            conn.execute("DELETE FROM users WHERE id=?", (user_id,))
            audit.record(conn, "user_deleted", who=admin, detail=row["username"], ip=client_ip(request))
            flash(request, "users.deleted", name=row["username"])
            return back("/admin/benutzer")
    raise HTTPException(400, "error.400")
