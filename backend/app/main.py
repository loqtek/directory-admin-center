import logging
import os
import threading
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import alerts, config, crypto, db, dcstore, dnsconf, sessions, tlsrt
from .ldapconn import LdapError
from .remote import RemoteError
from .routers import auth, custommacros, google, mailaccounts, stalwart, groupbulk, gppmacros, ldapscert, live, m365, notifications, system, pkistore, setup, stale, swdeploy, dcadmin, dcbackup, dcjoin, dcremove, dockerdc, sysvolrepl, directory, domain, gpo, macros, objects, oidc, replication, roles, settings, snapshots, sysvolsync, tls

logging.basicConfig(level=config.LOG_LEVEL, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("app")

@asynccontextmanager
async def lifespan(_app):
    startup()
    yield


# The API description lists every endpoint, so it's only served when asked for (API_DOCS=1), not to anyone who can reach the console.
_docs = os.environ.get("API_DOCS", "").strip().lower() in ("1", "true", "yes")
app = FastAPI(title="Directory Admin Center", lifespan=lifespan, redoc_url=None,
              docs_url="/api/docs" if _docs else None, openapi_url="/api/openapi.json" if _docs else None)


MAX_BODY = 256 * 1024 * 1024  # request bodies; the installer upload streams to disk and has its own 1 GiB limit


@app.middleware("http")
async def security_headers(request: Request, call_next):
    size = request.headers.get("content-length", "")
    if size.isdigit() and int(size) > MAX_BODY and request.url.path != "/api/macros/software/upload":
        return JSONResponse({"detail": "The request is too large"}, status_code=413)
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    if request.url.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
        resp.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    else:
        # style-src needs 'unsafe-inline' for Fluent UI's generated styles; scripts are only our own files
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; connect-src 'self'; frame-src 'self' blob:; frame-ancestors 'none'; "
            "base-uri 'self'; form-action 'self'; object-src 'none'")
    return resp


@app.exception_handler(LdapError)
async def ldap_error(request: Request, exc: LdapError):
    return JSONResponse({"detail": exc.message}, status_code=exc.status)


@app.exception_handler(RemoteError)
async def remote_error(request: Request, exc: RemoteError):
    return JSONResponse({"detail": exc.message}, status_code=exc.status)


for r in (auth.router, setup.router, ldapscert.router, pkistore.router, pkistore.public_router, live.router, directory.router, objects.router, domain.router, gpo.router, dcadmin.router,
          swdeploy.router, groupbulk.router, gppmacros.router, stale.router, custommacros.router, macros.router, settings.router, tls.router, dcjoin.router, dcremove.router, sysvolrepl.router, replication.router, sysvolsync.router, roles.router, oidc.router, snapshots.router, dcbackup.router):
    app.include_router(r)
app.include_router(m365.router)
app.include_router(m365.settings_router)
for r in (dockerdc.router, mailaccounts.router, google.router, google.settings_router, stalwart.router, stalwart.settings_router):
    app.include_router(r)
app.include_router(notifications.router)
app.include_router(notifications.settings_router)
app.include_router(system.router)


@app.get("/api/health")
def health():
    return {"ok": True}


def startup():
    db.conn()
    dnsconf.apply()  # a new container starts with Docker's DNS again
    dcstore.bootstrap_from_env()
    macros.seed()
    user = os.environ.get("LOCAL_ADMIN_USER", "").strip().lower()
    pw = os.environ.get("LOCAL_ADMIN_PASSWORD", "")
    if user and pw and not db.query("SELECT 1 FROM local_users WHERE username=?", (user,)):
        db.execute("INSERT INTO local_users(username, password_hash, role, display_name, disabled, created) "
                   "VALUES(?,?,?,?,0,?)", (user, crypto.hash_password(pw), "admin", "Local administrator", time.time()))
        log.info("Created local admin user %s from environment", user)
    auth.ensure_first_admin()

    def purge_loop():
        while True:
            time.sleep(60)
            sessions.purge()
    threading.Thread(target=purge_loop, daemon=True).start()
    tlsrt.start_maintenance()
    dcbackup.start_scheduler()
    alerts.start()


# ---- single page app
if os.path.isdir(config.STATIC_DIR):
    assets = os.path.join(config.STATIC_DIR, "assets")
    if os.path.isdir(assets):
        app.mount("/assets", StaticFiles(directory=assets), name="assets")  # file names carry a content hash

    @app.get("/{path:path}")
    def spa(path: str):
        if path.startswith("api/"):
            raise HTTPException(404)
        f = os.path.join(config.STATIC_DIR, path)
        if path and os.path.isfile(f) and os.path.realpath(f).startswith(os.path.realpath(config.STATIC_DIR) + os.sep):
            return FileResponse(f)
        # never cached, so a browser picks up a new version right after an update (the assets it names are versioned)
        return FileResponse(os.path.join(config.STATIC_DIR, "index.html"), headers={"Cache-Control": "no-cache"})
