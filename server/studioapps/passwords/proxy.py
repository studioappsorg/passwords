"""`<the app's address>/vault/…`: passed to the account's Vaultwarden (vaults.py), which only
listens on 127.0.0.1. The Bitwarden apps, browser extensions and web vault all talk to it here,
with their own sign-in, so this path is public in StudioHub (the manifest's `public_paths`): the
gateway names only the account.

Requests and answers pass through as they are, a piece at a time, and so do the live
notifications (a WebSocket) that tell the apps something changed. Vaultwarden's admin pages are
never passed on. The visitor's own address goes with each request (X-Real-IP), for Vaultwarden's
limits on sign-in attempts.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
from collections.abc import AsyncIterator
from typing import Any

import httpx
from starlette.concurrency import run_in_threadpool
from starlette.responses import HTMLResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from .config import Settings
from .vaults import Vault, Vaults, VaultsUnavailable

log = logging.getLogger("passwords")

PREFIX = "/vault"
HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
    "transfer-encoding", "upgrade", "x-real-ip", "x-forwarded-for", "forwarded",
}  # fmt: skip
UNAVAILABLE = (
    "<!doctype html><meta charset=utf-8><title>Passwords</title>"
    "<p style='font:16px system-ui;margin:2em'>Passwords isn't available just now. Try again in a minute.</p>"
)


def _plain(rest: str) -> bool:
    """No doubled slashes, no . or .. segments, no backslashes: the path means what it says."""
    parts = rest.split("/")[1:]
    return "\\" not in rest and all(p not in (".", "..") for p in parts) and "" not in parts[:-1]


def _rest(scope: Scope) -> str:
    path: str = scope.get("path", "")
    root: str = scope.get("root_path", "")
    return path[len(root) :] if root and path.startswith(root) else path


class VaultProxy:
    def __init__(self, app: ASGIApp, settings: Settings, vaults: Vaults) -> None:
        self.app = app
        self.settings = settings
        self.vaults = vaults
        self.client = httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=5.0), follow_redirects=False)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        rest = _rest(scope)
        if rest != PREFIX and not rest.startswith(PREFIX + "/"):
            return await self.app(scope, receive, send)
        if not _plain(rest) or rest.lower().startswith(PREFIX + "/admin"):
            # The admin pages are the app's alone (vaults.py), however the path is spelled.
            return await self._refuse(scope, receive, send, 404, "Not here")
        vault = await run_in_threadpool(self._vault)
        if vault is None:
            return await self._refuse(scope, receive, send, 503, UNAVAILABLE)
        if scope["type"] == "websocket":
            vault.open_sockets += 1
            try:
                return await self._websocket(vault, scope, receive, send)
            finally:
                vault.open_sockets -= 1
        return await self._http(vault, scope, receive, send)

    def _vault(self) -> Vault | None:
        try:
            return self.vaults.ensure(self.settings)
        except VaultsUnavailable as exc:
            log.error("%s", exc)
            return None

    async def _refuse(self, scope: Scope, receive: Receive, send: Send, status: int, text: str) -> None:
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        await HTMLResponse(text, status_code=status)(scope, receive, send)

    @staticmethod
    def _headers(scope: Scope) -> list[tuple[str, str]]:
        out = [
            (k.decode("latin-1"), v.decode("latin-1"))
            for k, v in scope.get("headers", [])
            if k.decode("latin-1").lower() not in HOP and k.lower() != b"host"
        ]
        host = next((v.decode("latin-1") for k, v in scope.get("headers", []) if k.lower() == b"host"), "")
        if host:
            out.append(("Host", host))
        client = scope.get("client")
        if client:
            with contextlib.suppress(ValueError):  # only a real address
                out.append(("X-Real-IP", str(ipaddress.ip_address(client[0]))))
        out.append(("X-Forwarded-Proto", "https" if scope.get("scheme") in ("https", "wss") else "http"))
        return out

    @staticmethod
    def _target(vault: Vault, scope: Scope, ws: bool = False) -> str:
        query = scope.get("query_string", b"").decode("latin-1")
        base = vault.base.replace("http://", "ws://") if ws else vault.base
        # As the client sent it (still encoded): checked above in its decoded form.
        raw = scope.get("raw_path")
        path = raw.decode("latin-1") if raw else scope["path"]
        return f"{base}{path}" + (f"?{query}" if query else "")

    async def _http(self, vault: Vault, scope: Scope, receive: Receive, send: Send) -> None:
        async def body() -> AsyncIterator[bytes]:
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                if chunk:
                    yield chunk
                if not message.get("more_body"):
                    return

        method = scope["method"]
        request = self.client.build_request(
            method,
            self._target(vault, scope),
            headers=self._headers(scope),
            content=body() if method not in ("GET", "HEAD") else None,
        )
        try:
            answer = await self.client.send(request, stream=True)
        except httpx.HTTPError as exc:
            log.warning("The vault didn't answer: %s", exc)
            await HTMLResponse(UNAVAILABLE, 502)(scope, receive, send)
            return
        try:
            await send({
                "type": "http.response.start",
                "status": answer.status_code,
                # As Vaultwarden sent them: the body passes through as it is (compressed or not).
                "headers": [
                    (k.encode("latin-1"), v.encode("latin-1"))
                    for k, v in answer.headers.multi_items()
                    if k.lower() not in HOP
                ],
            })  # fmt: skip
            async for chunk in answer.aiter_raw():
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
            await send({"type": "http.response.body", "body": b"", "more_body": False})
        finally:
            await answer.aclose()

    async def _websocket(self, vault: Vault, scope: Scope, receive: Receive, send: Send) -> None:
        from websockets.asyncio.client import connect as ws_connect
        from websockets.exceptions import ConnectionClosed

        first = await receive()
        if first["type"] != "websocket.connect":
            return
        skip = ("sec-websocket-key", "sec-websocket-version", "sec-websocket-extensions", "host")
        headers = [(k, v) for k, v in self._headers(scope) if k.lower() not in skip]
        protocols = [
            p.strip() for k, v in headers if k.lower() == "sec-websocket-protocol" for p in v.split(",")
        ]
        headers = [(k, v) for k, v in headers if k.lower() != "sec-websocket-protocol"]
        try:
            upstream = await ws_connect(
                self._target(vault, scope, ws=True), additional_headers=headers,
                subprotocols=protocols or None, max_size=4_000_000,  # type: ignore[arg-type]
            )  # fmt: skip
        except Exception as exc:
            log.warning("The vault's notifications didn't connect: %s", exc)
            await send({"type": "websocket.close", "code": 1011})
            return
        await send({"type": "websocket.accept", "subprotocol": upstream.subprotocol})

        async def to_vault() -> None:
            while True:
                message = await receive()
                if message["type"] == "websocket.disconnect":
                    await upstream.close()
                    return
                data: Any = message.get("bytes") if message.get("bytes") is not None else message.get("text")
                if data is not None:
                    await upstream.send(data)

        async def to_client() -> None:
            try:
                async for data in upstream:
                    if isinstance(data, bytes):
                        await send({"type": "websocket.send", "bytes": data})
                    else:
                        await send({"type": "websocket.send", "text": data})
                await send({"type": "websocket.close", "code": 1000})
            except (ConnectionClosed, OSError, RuntimeError):
                pass  # the other side has gone: nothing more to pass on
            except Exception as exc:
                log.debug("The vault's notifications ended: %s", exc)

        tasks = [asyncio.create_task(to_vault()), asyncio.create_task(to_client())]
        _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await upstream.close()
