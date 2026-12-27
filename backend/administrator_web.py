"""Explicit loopback HTTPS composition for the isolated browser build."""

from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse
from starlette.staticfiles import StaticFiles

from .activation_browser import _denied
from .administrator_auth import create_administrator_app


_WEB_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
                               "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


def create_loopback_web(origin: str, build: Path, entry_name: str):
    parsed = urlsplit(origin)
    if parsed.scheme != "https" or parsed.hostname != "127.0.0.1" or origin != f"https://{parsed.netloc}":
        raise ValueError("The isolated browser requires a loopback HTTPS origin")
    entry = build / entry_name
    if not entry.is_file():
        raise ValueError("Build the administration frontend before starting the isolated app")
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None, redirect_slashes=False)

    @app.middleware("http")
    async def loopback(request: Request, call_next):
        if (request.client is None or request.client.host != "127.0.0.1" or request.url.scheme != "https"
                or request.headers.getlist("host") != [parsed.netloc] or request.url.query):
            return _denied()
        response = await call_next(request)
        if request.method in {"GET", "HEAD"}:
            response.headers.update(_WEB_HEADERS)
        return response

    @app.get("/", include_in_schema=False)
    async def index():
        return FileResponse(entry, media_type="text/html")

    app.mount("/assets", StaticFiles(directory=build / "assets"))
    return app


def create_administrator_web(origin: str, build: Path, *, enable_gate_console: bool = False, **services):
    """Use independently provisioned private clients. No production route mounts this app."""
    if enable_gate_console:
        if any(services.get(name) is None for name in ("manual_gate","gate_history","facility_management")):
            raise ValueError("The isolated console requires private command, history and facility clients")
    else:
        services.pop("manual_gate", None)
    app = create_loopback_web(origin, build, "index.html")

    @app.get("/configuration.json", include_in_schema=False)
    async def configuration():
        return {"gate_console": enable_gate_console, **({"operator": True} if services.get("enable_operator") else {})}

    if services.get("enable_operator"):
        @app.get("/operator", include_in_schema=False)
        async def operator_entry():
            return FileResponse(build / "index.html", media_type="text/html")

    app.mount("/", create_administrator_app(origin, **services))
    return app
