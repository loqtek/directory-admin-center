import logging
import os
import threading
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import config, crypto, db, dcstore, sessions, tlsrt
from .ldapconn import LdapError
from .remote import RemoteError
from .routers import auth, custommacros, groupbulk, gppmacros, live, pkistore, setup, stale, swdeploy, dcadmin, dcbackup, dcjoin, dcremove, sysvolrepl, directory, domain, gpo, macros, objects, oidc, replication, roles, settings, snapshots, sysvolsync, tls

logging.basicConfig(level=config.LOG_LEVEL, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("app")

app = FastAPI(title="Directory Admin Center", docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.url.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    else:
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; connect-src 'self'; frame-src 'self' blob:; frame-ancestors 'none'")
    return resp


@app.exception_handler(LdapError)
async def ldap_error(request: Request, exc: LdapError):
    return JSONResponse({"detail": exc.message}, status_code=exc.status)


@app.exception_handler(RemoteError)
async def remote_error(request: Request, exc: RemoteError):
    return JSONResponse({"detail": exc.message}, status_code=exc.status)


for r in (auth.router, setup.router, pkistore.router, pkistore.public_router, live.router, directory.router, objects.router, domain.router, gpo.router, dcadmin.router,
          swdeploy.router, groupbulk.router, gppmacros.router, stale.router, custommacros.router, macros.router, settings.router, tls.router, dcjoin.router, dcremove.router, sysvolrepl.router, replication.router, sysvolsync.router, roles.router, oidc.router, snapshots.router, dcbackup.router):
    app.include_router(r)


@app.get("/api/health")
def health():
    return {"ok": True}


@app.on_event("startup")
def startup():
    db.conn()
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
        if path and os.path.isfile(f) and os.path.realpath(f).startswith(os.path.realpath(config.STATIC_DIR)):
            return FileResponse(f)
        # never cached, so a browser picks up a new version right after an update (the assets it names are versioned)
        return FileResponse(os.path.join(config.STATIC_DIR, "index.html"), headers={"Cache-Control": "no-cache"})
