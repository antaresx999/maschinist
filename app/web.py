"""Gemeinsame Helfer der Seiten: Vorlagen, Sprache, Sitzung, Rechte."""
from datetime import datetime, timezone
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.templating import Jinja2Templates

from . import RELEASE, config, db, i18n, modules, watch
from .security import csrf_token

BASE_DIR = Path(__file__).parent
templates = Jinja2Templates(directory=BASE_DIR / "templates")


def local_dt(value, with_time=True):
    """SQLite speichert UTC – angezeigt wird in der Zeitzone des Servers."""
    if not value:
        return ""
    try:
        dt = datetime.strptime(str(value)[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).astimezone()
        return dt.strftime("%d.%m.%Y %H:%M" if with_time else "%d.%m.%Y")
    except ValueError:
        return value


def filesize(count):
    """Bytes -> «12.3 MB»"""
    if count is None:
        return "–"
    size, units = float(count), ["B", "kB", "MB", "GB", "TB"]
    while size >= 1000 and len(units) > 1:
        size, units = size / 1000, units[1:]
    return ("{:.0f} {}" if units[0] == "B" else "{:.1f} {}").format(size, units[0])


templates.env.filters.update(dt=local_dt, filesize=filesize)
templates.env.globals.update(site_name=config.SITE_NAME, release=RELEASE, LANGS=i18n.LANGS,
                             LANG_NAMES=i18n.LANG_NAMES, password_min=config.PASSWORD_MIN,
                             READ=modules.READ, WRITE=modules.WRITE)


class Redirect(Exception):
    def __init__(self, url):
        self.url = url


# --------------------------------------------------------------------------- #
# Sitzung
# --------------------------------------------------------------------------- #

def current_user(request: Request):
    """Angemeldeter Benutzer samt seinen Rechten (``user["rights"]``) oder None."""
    if "_user" in request.scope:
        return request.scope["_user"]
    user = None
    uid = request.session.get("uid")
    if uid:
        with db.get() as conn:
            user = db.one(conn, "SELECT id, username, display_name, role, lang, session_epoch, totp_on FROM users "
                                "WHERE id=? AND active=1", (uid,))
            if user and user["session_epoch"] != request.session.get("epoch"):
                user = None
            if user:
                user["rights"] = modules.rights_of(conn, user)
        if not user:
            request.session.pop("uid", None)
            request.session.pop("epoch", None)
    request.scope["_user"] = user
    return user


def sign_in(request, user):
    request.session.clear()
    request.session["uid"] = user["id"]
    request.session["epoch"] = user["session_epoch"]
    request.scope.pop("_user", None)


def require_user(request: Request):
    user = current_user(request)
    if not user:
        raise Redirect("/login?next=" + request.url.path)
    return user


def require_admin(request: Request):
    user = require_user(request)
    if user["role"] != "admin":
        raise HTTPException(403, "error.admin_only")
    return user


def require_module(request: Request, key, write=False):
    """Benutzer mit Recht am Modul; ``write=True`` verlangt das Recht «schreiben»."""
    user = require_user(request)
    level = user["rights"].get(key, modules.NONE)
    if level < (modules.WRITE if write else modules.READ):
        raise HTTPException(403, "error.no_write" if write and level else "error.no_access")
    return user


def client_ip(request):
    return request.client.host if request.client else "?"


# --------------------------------------------------------------------------- #
# Sprache
# --------------------------------------------------------------------------- #

def lang_of(request: Request):
    """Sprache des Benutzers, sonst die im Browser gewählte, sonst die vom Browser gewünschte."""
    if "_lang" in request.scope:
        return request.scope["_lang"]
    user = current_user(request)
    lang = user["lang"] if user else ""
    if lang not in i18n.LANGS:
        lang = request.cookies.get("lang", "")
    if lang not in i18n.LANGS:
        lang = i18n.from_header(request.headers.get("accept-language")) or config.DEFAULT_LANG
    if lang not in i18n.LANGS:
        lang = i18n.FALLBACK
    request.scope["_lang"] = lang
    return lang


def tr(request, key, **kw):
    return i18n.translate(lang_of(request), key, **kw)


def flash(request, key, kind="ok", **kw):
    request.session["flash"] = {"msg": tr(request, key, **kw), "kind": kind}


def render(request, name, ctx=None, status=200):
    ctx = dict(ctx or {})
    user = current_user(request)
    lang = lang_of(request)
    ctx.setdefault("user", user)
    ctx["lang"] = lang
    ctx["t"] = lambda key, **kw: i18n.translate(lang, key, **kw)
    ctx["nav_modules"] = modules.visible(user["rights"]) if user else []
    if user:        # offene Störungen fürs Menü – soweit der Benutzer das Modul lesen darf
        allowed = None if user["role"] == "admin" else {k for k, level in user["rights"].items() if level >= modules.READ}
        with db.read() as conn:
            ctx["open_incidents"] = watch.count_open(conn, allowed)
    ctx["csrf"] = csrf_token(request)
    ctx["flash"] = request.session.pop("flash", None)
    return templates.TemplateResponse(request, name, ctx, status_code=status)
