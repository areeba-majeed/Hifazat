"""Application factory (app.main creates the running instance)."""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException

from .audit import AuditLogger
from .config import Settings
from .crypto import KeyRing
from .db import make_engine, make_session_factory
from .security import LoginRequired
from .storage import BlobStore

HERE = Path(__file__).resolve().parent

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",   # share-link tokens never leak via Referer
    "Cache-Control": "no-store",        # no sensitive pages in browser cache
}


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    app = FastAPI(title="Secure Document Management System", docs_url=None, redoc_url=None)

    engine = make_engine(settings.db_path)
    app.state.settings = settings
    app.state.engine = engine
    app.state.SessionLocal = make_session_factory(engine)
    app.state.keys = KeyRing(settings.key_dir)
    app.state.blobs = BlobStore(settings.blob_dir)
    app.state.audit = AuditLogger(app.state.SessionLocal, app.state.keys,
                                  settings.audit_anchor_path)

    templates = Jinja2Templates(directory=str(HERE / "templates"))
    templates.env.filters["dt"] = lambda d: d.strftime("%Y-%m-%d %H:%M UTC") if d else "never"
    templates.env.filters["size"] = _human_size
    app.state.templates = templates

    app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        return response

    @app.exception_handler(LoginRequired)
    async def _login_required(request: Request, exc: LoginRequired):
        return RedirectResponse("/login", status_code=303)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError):
        # Friendly page instead of raw JSON; no internal details leaked.
        fields = sorted({str(e.get("loc", ["", "?"])[-1]) for e in exc.errors()})
        return templates.TemplateResponse(
            request, "error.html",
            {"user": None, "status": 400,
             "message": "Some form fields are missing or invalid: " + ", ".join(fields) + "."},
            status_code=400)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException):
        return templates.TemplateResponse(
            request, "error.html",
            {"user": None, "status": exc.status_code, "message": exc.detail},
            status_code=exc.status_code)

    from .routes_auth import router as auth_router
    from .routes_docs import router as docs_router
    from .routes_admin import router as admin_router
    app.include_router(auth_router)
    app.include_router(docs_router)
    app.include_router(admin_router)
    return app


def _human_size(n: int) -> str:
    for unit in ("B", "KB", "MB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def render(request: Request, name: str, ctx=None, status_code: int = 200, **context):
    return request.app.state.templates.TemplateResponse(
        request, name,
        {"user": ctx.user if ctx else None,
         "csrf": ctx.session.csrf_token if ctx else context.pop("csrf", ""),
         **context},
        status_code=status_code)
