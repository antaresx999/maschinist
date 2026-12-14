"""Maschinist – Start des Programms."""
import logging
import secrets
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from . import RELEASE, config, console, db, i18n, metrics, ssh, tasks  # noqa: F401 (metrics trägt seine Aufgabe beim Zeitgeber ein)
from .routes import router
from .routes_apps import router as apps_router
from .routes_templates import router as templates_router
from .routes_backup import router as backup_router
from .routes_console import router as console_router
from .routes_hosts import router as hosts_router
from .routes_ipmi import router as ipmi_router
from .routes_log import router as log_router
from .routes_nas import router as nas_router
from .routes_plans import router as plans_router
from .routes_systems import router as systems_router
from .routes_watch import router as watch_router
from .security import hash_password
from .web import BASE_DIR, Redirect, render, tr

log = logging.getLogger("maschinist")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

config.ensure_dirs()
db.init()


def first_admin():
    """Legt beim ersten Start ein Administrator-Konto an."""
    with db.get() as conn:
        if conn.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0]:
            return
        pw = config.ADMIN_PASSWORD or secrets.token_urlsafe(12)
        conn.execute("INSERT INTO users (username, display_name, password_hash, role) VALUES (?,?,?,'admin')",
                     (config.ADMIN_USER, "Administrator", hash_password(pw)))
        if not config.ADMIN_PASSWORD:
            path = config.DATA_DIR / "initial-admin-password.txt"
            path.touch(mode=0o600)
            path.write_text("Benutzer: {}\nPasswort: {}\n".format(config.ADMIN_USER, pw))
            log.warning("Administrator-Konto '%s' angelegt. Das Passwort steht in %s", config.ADMIN_USER, path)


@asynccontextmanager
async def lifespan(app):
    first_admin()
    ssh.sweep()
    tasks.start()
    yield
    console.close_all()
    tasks.stop()


app = FastAPI(title="Maschinist", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.add_middleware(
    SessionMiddleware,
    secret_key=config.secret_key(),
    session_cookie="maschinist_session",
    max_age=config.SESSION_DAYS * 86400,
    same_site="lax",
    https_only=config.COOKIE_SECURE,
)
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
app.include_router(router)
app.include_router(systems_router)
app.include_router(log_router)
app.include_router(backup_router)
app.include_router(console_router)
app.include_router(ipmi_router)
app.include_router(watch_router)
app.include_router(templates_router)  # vor den Seiten der Anwendungen: /anwendungen/vorlagen ist keine Nummer einer Anwendung
app.include_router(apps_router)
app.include_router(nas_router)
app.include_router(plans_router)       # vor den Seiten der Systeme: /systeme/plaene ist keine Nummer eines Systems
app.include_router(hosts_router)


@app.middleware("http")
async def security_headers(request, call_next):
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    resp.headers.setdefault("Content-Security-Policy",
                            "default-src 'self'; img-src 'self' data:; object-src 'none'; "
                            "frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
    if not request.url.path.startswith("/static/"):
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp


@app.exception_handler(Redirect)
async def _redirect_handler(request, exc):
    return RedirectResponse(exc.url, status_code=303)


@app.exception_handler(StarletteHTTPException)
async def _http_error(request, exc):
    # detail ist ein Schlüssel der Sprachdateien; sonst gilt der allgemeine Text zum Statuscode
    key = exc.detail if isinstance(exc.detail, str) and i18n.known(exc.detail) else "error.{}".format(exc.status_code)
    message = tr(request, key) if i18n.known(key) else tr(request, "error.other")
    if request.url.path.startswith("/api/"):
        return JSONResponse({"error": message}, status_code=exc.status_code)
    return render(request, "error.html", {"code": exc.status_code, "message": message}, status=exc.status_code)


@app.exception_handler(RequestValidationError)
async def _bad_address(request, exc):
    # z. B. /admin/benutzer/abc: Für den Besucher ist das eine Seite, die es nicht gibt
    return await _http_error(request, StarletteHTTPException(404))


@app.get("/healthz")
def healthz():
    return {"status": "ok", "version": RELEASE}
