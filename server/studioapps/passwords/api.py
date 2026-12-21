"""The app's own API, and signing in to a vault.

- `GET /api/v1/me`: the person asking, their vault, and what the Bitwarden apps need.
- `GET /api/v1/people`: everyone given Passwords and whether their vault is set up (owners).
- `GET /api/v1/qr.svg`: the server address as a QR code, for phones.
- `GET /sso/authorize`: the person's browser, signed in to StudioHub, opening their vault.
- `/_sso/<account>/...`: Vaultwarden, from inside the container: discovery, keys, token, userinfo.
"""

from __future__ import annotations

import base64
import contextlib
import io
import time
from collections.abc import Iterator
from typing import Annotated, Any
from urllib.parse import unquote_plus, urlencode

from fastapi import APIRouter, Form, Header, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from . import hub, sso, store, vaults
from .config import ACCOUNT_NAME, Settings, account
from .errors import ProblemError

router = APIRouter(prefix="/api/v1", tags=["passwords"])
signin = APIRouter(prefix="/sso", include_in_schema=False)
internal = APIRouter(prefix=f"{sso.INTERNAL}/{{name}}", include_in_schema=False)


def _settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def server_address(settings: Settings) -> str:
    """What to type into the Bitwarden apps' Self-hosted, Server URL."""
    return f"{settings.public_url}/vault"


@router.get("/health", summary="Health check")
def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/me", summary="Me, my vault, and what the Bitwarden apps need")
def me(request: Request) -> dict[str, Any]:
    settings = _settings(request)
    person = hub.signed_in(settings, request)
    found = vaults.made(settings, [person.vault_email]).get(person.vault_email, {})
    return {
        "name": person.name,
        "email": person.email,
        "role": person.role,
        "vault": {
            "email": person.vault_email,
            "made": bool(found),
            "set_up": bool(found.get("set_up")),
            "switched_on": bool(found.get("enabled", True)),
            "last_used": found.get("last_used"),
        },
        "server": server_address(settings),
        "identifier": sso.IDENTIFIER,
        "open_vault": f"{settings.public_url}/vault/#/sso?identifier={sso.IDENTIFIER}",
        "installed": vaults.VAULTS.available(settings),
    }


@router.get("/people", summary="Everyone given Passwords, and whether their vault is set up")
def people(request: Request) -> dict[str, Any]:
    settings = _settings(request)
    person = hub.signed_in(settings, request)
    if person.role != "owner":
        raise ProblemError(403, "owners-only", "Only owners can see this")
    conn = store.connect(settings)
    try:
        everyone = store.everyone(conn)
    finally:
        conn.close()
    found = vaults.made(settings, [p.vault_email for p in everyone])
    return {
        "people": [
            {
                "name": p.name,
                "email": p.email,
                "has_passwords": p.active,
                "vault_set_up": bool(found.get(p.vault_email, {}).get("set_up")),
                "last_used": found.get(p.vault_email, {}).get("last_used"),
            }
            for p in everyone
        ]
    }


@router.get("/qr.svg", summary="The server address as a QR code")
def qr(request: Request) -> Response:
    import segno

    settings = _settings(request)
    hub.signed_in(settings, request)
    out = io.BytesIO()
    segno.make(server_address(settings), error="m").save(out, kind="svg", scale=5, border=2, dark="#111")
    return Response(out.getvalue(), media_type="image/svg+xml", headers={"Cache-Control": "no-store"})


# ---------------------------------------------------------------------------- signing in to a vault


def _back(redirect_uri: str, state: str, **found: str) -> RedirectResponse:
    query = urlencode({**found, "state": state})
    return RedirectResponse(f"{redirect_uri}?{query}", status_code=302)


@signin.get("/authorize")
def authorize(
    request: Request,
    client_id: str = "",
    redirect_uri: str = "",
    response_type: str = "",
    state: str = "",
    nonce: str = "",
    code_challenge: str = "",
    code_challenge_method: str = "",
) -> Response:
    """Vaultwarden sends the browser here. The gateway has signed the person in to StudioHub, so
    the app vouches for them to their vault with a one-use code."""
    settings = _settings(request)
    if client_id != sso.CLIENT_ID or redirect_uri != sso.vault_callback(settings):
        # Not our vault asking: say so here, and send the browser nowhere.
        raise ProblemError(400, "not-our-vault", "This sign-in isn't for this business's Passwords")
    if response_type != "code" or not state or (code_challenge and code_challenge_method != "S256"):
        return _back(redirect_uri, state, error="invalid_request", error_description="Unsupported request")
    person = hub.signed_in(settings, request)
    if not person.active:
        return _back(
            redirect_uri, state, error="access_denied",
            error_description="You don't have Passwords. Ask an owner in StudioHub.",
        )  # fmt: skip
    grant = sso.Grant(
        account=sso.account_key(settings), sub=person.hub_id, email=person.vault_email,
        name=person.name or person.email, nonce=nonce, challenge=code_challenge,
        redirect_uri=redirect_uri, expires=time.time() + sso.CODE_SECONDS,
    )  # fmt: skip
    return _back(redirect_uri, state, code=sso.CODES.issue(grant))


# ---------------------------------------------------------------------------- Vaultwarden's calls


@contextlib.contextmanager
def _in(request: Request, name: str) -> Iterator[None]:
    """Work for the account the path names."""
    if not ACCOUNT_NAME.match(name) or name not in _settings(request).hub_accounts():
        raise ProblemError(404, "not-found", "Not found")
    with account(name):
        yield


@internal.get("/.well-known/openid-configuration")
def discovery(request: Request, name: str) -> dict[str, Any]:
    with _in(request, name):
        return sso.discovery(_settings(request))


@internal.get("/jwks")
def jwks(request: Request, name: str) -> dict[str, Any]:
    with _in(request, name):
        return sso.jwks(_settings(request))


def _oauth_error(error: str, status: int = 400) -> JSONResponse:
    return JSONResponse({"error": error}, status_code=status, headers={"Cache-Control": "no-store"})


@internal.post("/token")
def token(
    request: Request,
    name: str,
    grant_type: Annotated[str, Form()] = "",
    code: Annotated[str, Form()] = "",
    redirect_uri: Annotated[str, Form()] = "",
    client_id: Annotated[str, Form()] = "",
    client_secret: Annotated[str, Form()] = "",
    code_verifier: Annotated[str | None, Form()] = None,
    authorization: Annotated[str | None, Header()] = None,
) -> Response:
    with _in(request, name):
        settings = _settings(request)
        if authorization and authorization.lower().startswith("basic "):
            try:
                given_id, _, given_secret = base64.b64decode(authorization[6:]).decode().partition(":")
            except ValueError:
                return _oauth_error("invalid_client", 401)
            client_id, client_secret = unquote_plus(given_id), unquote_plus(given_secret)
        if client_id != sso.CLIENT_ID or not sso.secret_ok(settings, client_secret):
            return _oauth_error("invalid_client", 401)
        if grant_type != "authorization_code":
            return _oauth_error("unsupported_grant_type")
        grant = sso.CODES.redeem(code)
        if (
            grant is None
            or grant.account != sso.account_key(settings)
            or grant.redirect_uri != redirect_uri
            or not sso.pkce_ok(grant.challenge, code_verifier)
        ):
            return _oauth_error("invalid_grant")
        return JSONResponse(
            {
                "access_token": sso.CODES.token(grant),
                "token_type": "Bearer",
                "expires_in": sso.TOKEN_SECONDS,
                "id_token": sso.id_token(settings, grant),
                "scope": "openid email profile",
            },
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )


@internal.api_route("/userinfo", methods=["GET", "POST"])
def userinfo(request: Request, name: str, authorization: Annotated[str | None, Header()] = None) -> Response:
    with _in(request, name):
        settings = _settings(request)
        bearer = (authorization or "")[7:] if (authorization or "").lower().startswith("bearer ") else ""
        grant = sso.CODES.holder(bearer)
        if grant is None or grant.account != sso.account_key(settings):
            return _oauth_error("invalid_token", 401)
        return JSONResponse(sso.claims(grant))
