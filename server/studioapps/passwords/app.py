"""The app: StudioHub's gateway in front, the vaults behind (docs/Passwords-Design.md §3.1).

Layers, outermost first:

1. `GatewayOrLocalSignIn`: only StudioHub's gateway may reach the app, plus the hub's own signed
   calls and the health check, and one exception: the account's own vault, in this container,
   calling `/_sso/…` on 127.0.0.1 to sign someone in. Nothing else answers 127.0.0.1.
2. `BasePath`: the app lives at /passwords.
3. `AccountScope`: every request under it is for the account the gateway names.
4. `VaultProxy` (proxy.py): /passwords/vault/… goes to that account's Vaultwarden.
5. The app's own pages and API.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from starlette.concurrency import run_in_threadpool
from starlette.types import ASGIApp, Receive, Scope, Send
from studioapps.hub import GatewayOnly

from . import __version__, api, errors, hub, sso, store, vaultmail, vaults, web
from .config import ACCOUNT_NAME, CURRENT_ACCOUNT, Settings, account
from .proxy import VaultProxy

log = logging.getLogger("passwords")

HEALTH = "/api/v1/health"
OUTSIDE = (HEALTH, "/_studio", f"{sso.INTERNAL}/")
"""Reached without the base path: the health check, the hub's calls and the vaults' sign-in calls."""

LOOPBACK = frozenset({"127.0.0.1", "::1"})


class GatewayOrLocalSignIn(GatewayOnly):
    """Only the gateway, except the vaults' own sign-in calls from inside the container. Behind
    StudioHub this rule turned those calls away in Inbox 0.30 ("403 Forbidden" on opening the
    vault): they come from 127.0.0.1, so those paths, and only those, answer it."""

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        peer = (scope.get("client") or ("", 0))[0]
        path: str = scope.get("path", "")
        if scope["type"] == "http" and peer in LOOPBACK and path.startswith(f"{sso.INTERNAL}/"):
            await self.app(scope, receive, send)
            return
        if path.startswith(f"{sso.INTERNAL}/"):  # from anywhere else: never
            await errors.problems.send(send, 403, "not-here", "Not here", "Not here.")
            return
        await super().__call__(scope, receive, send)


class BasePath:
    """The app lives under a path (/passwords): it's the request's root_path. Anything outside it
    goes to the app's start, except what's in OUTSIDE."""

    def __init__(self, app: ASGIApp, base: str) -> None:
        self.app = app
        self.base = base

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in ("http", "websocket"):
            path: str = scope["path"]
            if path.startswith(self.base + "/"):
                scope = {**scope, "root_path": self.base}
            elif path.startswith(OUTSIDE) or path == "/_studio":
                pass
            elif scope["type"] == "http":
                await Response(status_code=307, headers={"Location": self.base + "/"})(scope, receive, send)
                return
            else:
                await send({"type": "websocket.close", "code": 1008})
                return
        await self.app(scope, receive, send)


class AccountScope:
    """Under the base path: every request is for the account the gateway names."""

    def __init__(self, app: ASGIApp, settings: Settings) -> None:
        self.app = app
        self.settings = settings
        self._ready: set[str] = set()
        self._lock = threading.Lock()

    def _ready_account(self, name: str) -> None:
        if name in self._ready:
            return
        with self._lock, account(name):
            store.connect(self.settings).close()  # the account's folder and database
            self._ready.add(name)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket") or not scope.get("root_path"):
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        name = headers.get("x-studio-account", "")
        if not ACCOUNT_NAME.match(name) or not hub.ACCOUNT_ID.match(headers.get("x-studio-account-id", "")):
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
                return None
            await errors.problems.send(
                send, 404, "no-account", "No account", "Open Passwords from StudioHub."
            )
            return None
        await run_in_threadpool(self._ready_account, name)
        token = CURRENT_ACCOUNT.set(name)
        try:
            await self.app(scope, receive, send)
        finally:
            CURRENT_ACCOUNT.reset(token)
        return None


def _sweep(settings: Settings, stop: threading.Event) -> None:
    """Stop the vaults nobody's using (hosted hubs: one for every account)."""
    while not stop.wait(60):
        try:
            vaults.VAULTS.stop_idle(settings.idle_minutes)
        except Exception:
            log.exception("Stopping idle vaults failed")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        threading.Thread(target=hub.report_started, args=(settings,), daemon=True).start()
        stop = threading.Event()
        if settings.idle_minutes > 0:
            threading.Thread(target=_sweep, args=(settings, stop), name="vault-sweep", daemon=True).start()
        yield
        stop.set()
        vaults.VAULTS.stop()
        vaultmail.stop()

    app = FastAPI(
        title="Passwords API",
        version=__version__,
        lifespan=lifespan,
        openapi_url="/api/v1/openapi.json",
        docs_url=None,
        redoc_url=None,
    )
    app.state.settings = settings
    errors.install(app)

    @app.middleware("http")
    async def protect(request: Request, call_next):  # type: ignore[no-untyped-def]
        """Not framed by anything but the hub's own pages; the vault (proxied) sets its own."""
        response: Response = await call_next(request)
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Content-Security-Policy", "frame-ancestors 'self'")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        return response

    app.include_router(api.router)
    app.include_router(api.signin)
    app.include_router(api.internal)
    app.include_router(hub.studio_router(settings, hub.hub_keys(settings)))
    app.include_router(web.router)  # last: it answers the app's own pages

    app.add_middleware(VaultProxy, settings=settings, vaults=vaults.VAULTS)
    app.add_middleware(AccountScope, settings=settings)
    app.add_middleware(BasePath, base=settings.base_path)
    app.add_middleware(
        GatewayOrLocalSignIn,
        name="Passwords",
        gateway_ips=settings.gateway_ips,
        problems=errors.problems,
        open_paths=[HEALTH],
    )
    return app
