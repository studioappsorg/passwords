"""Running behind StudioHub: the hub's calls (`/_studio/…`) and who's asking (docs/Passwords-Design.md §3.3).

StudioHub signs people in, says who has Passwords and with what role, and sends every request
through its gateway at STUDIO_BASE_PATH (/passwords) with X-Studio-* headers, which the app
believes only from STUDIO_GATEWAY_IPS (app.py). Here:

- the manifest, and health;
- people given Passwords, changed, or losing it: their vault is switched off when they lose it
  (kept, not deleted), and back on if they're given it again;
- each account's folder, made when first needed.
"""

from __future__ import annotations

import logging
import re
import threading
from typing import Annotated, Any
from urllib.parse import quote, unquote

from fastapi import APIRouter, Depends, Header, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from studioapps.hub import HubKeys
from studioapps.hub import get_json as _get_json
from studioapps.hub import report_started as _report_started

from . import __version__, store, vaults
from .config import ACCOUNT_NAME, APP_FOLDER, Settings, account
from .errors import ProblemError

log = logging.getLogger("passwords")

SLUG = APP_FOLDER
ROLES = [{"id": "owner", "name": "Owner"}, {"id": "user", "name": "User"}]

MANIFEST: dict[str, Any] = {
    "slug": SLUG,
    "name": "Passwords",
    "version": __version__,
    "contract": 2,
    "roles": ROLES,
    "default_role": "user",
    "port": 8080,
    # The Bitwarden apps, extensions and web vault sign in to the vault themselves (proxy.py).
    "public_paths": ["/vault/"],
    "uses_settings": [],
    "stats": [
        {"id": "vaults", "label": "Vaults set up", "format": "number", "link": f"/{SLUG}/people"},
    ],
    "attention": False,
    "search": False,
    "events": [],
    "actions": [],
}

ACCOUNT_ID = re.compile(r"^acc_[A-Za-z0-9]{1,36}$")


def role_of(value: str) -> str:
    return "owner" if value == "owner" else "user"


# ---------------------------------------------------------------------------- who's asking


class Who(BaseModel):
    hub_id: str
    email: str
    name: str
    role: str


def who(headers: dict[str, str]) -> Who | None:
    """The person the gateway says is asking, if any."""
    hub_id = headers.get("x-studio-user", "").strip()
    email = headers.get("x-studio-email", "").strip().lower()
    if not hub_id or not email:
        return None
    return Who(
        hub_id=hub_id,
        email=email,
        name=unquote(headers.get("x-studio-name", "")).strip(),
        role=role_of(headers.get("x-studio-role", "user")),
    )


def signed_in(settings: Settings, request: Request) -> store.Person:
    """The person asking, as the app knows them (kept up to date from the gateway's headers)."""
    found = who({k.lower(): v for k, v in request.headers.items()})
    if found is None:
        raise ProblemError(401, "not-signed-in", "Open Passwords from StudioHub")
    conn = store.connect(settings)
    try:
        person = store.upsert(conn, found.hub_id, found.email, found.name, found.role, True)
        store.seen(conn, found.hub_id)
    finally:
        conn.close()
    return person


# ---------------------------------------------------------------------------- the hub's calls


def hub_keys(settings: Settings) -> HubKeys:
    return HubKeys(settings.hub_url, SLUG, lambda url: _get_json(url))


def report_started(settings: Settings) -> None:
    _report_started(SLUG, __version__, settings.hub_url, settings.app_credential)


class UserDocument(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: Annotated[str, Field(min_length=1, max_length=100)]
    userName: Annotated[str, Field(min_length=3, max_length=320)]
    name: dict[str, str] = Field(default_factory=dict)
    active: bool = True
    role: str = "user"


class Provision(BaseModel):
    model_config = ConfigDict(extra="ignore")
    account_id: Annotated[str, Field(min_length=5, max_length=40)]
    name: Annotated[str, Field(max_length=200)] = ""


def _later(settings: Settings, name: str, emails: dict[str, bool]) -> None:
    """Vaults switched on or off in the background: the hub isn't kept waiting for a vault to start."""
    if emails:
        threading.Thread(
            target=vaults.review, args=(settings, name, emails), name="vault-access", daemon=True
        ).start()


def studio_router(settings: Settings, keys: HubKeys) -> APIRouter:
    router = APIRouter(prefix="/_studio", include_in_schema=False)

    def hub_call(authorization: Annotated[str | None, Header()] = None) -> dict[str, Any]:
        token = (authorization or "").removeprefix("Bearer ").strip()
        if not token:
            raise ProblemError(401, "bad-token", "StudioHub's signed token is missing")
        return keys.verify(token)

    signed = [Depends(hub_call)]

    def checked(name: str) -> str:
        if not ACCOUNT_NAME.match(name):
            raise ProblemError(404, "no-account", "No such account")
        return name

    @router.get("/manifest")
    def manifest() -> dict[str, Any]:
        return MANIFEST

    @router.get("/health")
    def health() -> dict[str, Any]:
        installed = vaults.VAULTS.available(settings)
        return {"status": "ok" if installed else "degraded", "version": __version__, "vault": installed}

    @router.post("/accounts/{name}/provision", dependencies=signed)
    def provision(name: str, body: Provision) -> dict[str, Any]:
        if not ACCOUNT_ID.match(body.account_id):
            raise ProblemError(422, "bad-account", "Not an account id")
        with account(checked(name)):
            conn = store.connect(settings)
            try:
                with store.transaction(conn):
                    store.put_fact(conn, "account_id", body.account_id)
                    if body.name.strip():
                        store.put_fact(conn, "account_name", body.name.strip())
            finally:
                conn.close()
        return {"account": name, "provisioned": True}

    @router.post("/accounts/{name}/deprovision", status_code=204, dependencies=signed)
    def deprovision(name: str) -> Response:
        # The vaults are kept until the account itself is deleted; this one just stops.
        vaults.VAULTS.stop(checked(name))
        return Response(status_code=204)

    @router.put("/accounts/{name}/users/{user_id}", dependencies=signed)
    def put_user(name: str, user_id: str, body: UserDocument) -> dict[str, Any]:
        with account(checked(name)):
            conn = store.connect(settings)
            try:
                before = store.person(conn, user_id)
                person = store.upsert(
                    conn,
                    user_id,
                    body.userName,
                    body.name.get("formatted", ""),
                    role_of(body.role),
                    body.active,
                )
            finally:
                conn.close()
        if before is None or before.active != person.active:
            _later(settings, name, {person.vault_email: person.active})
        return {"id": user_id}

    @router.delete("/accounts/{name}/users/{user_id}", status_code=204, dependencies=signed)
    def delete_user(name: str, user_id: str) -> Response:
        """They no longer have Passwords: their vault is switched off, and kept."""
        with account(checked(name)):
            conn = store.connect(settings)
            try:
                found = store.person(conn, user_id)
                if found is not None and found.active:
                    with store.transaction(conn):
                        conn.execute("UPDATE people SET active = 0 WHERE hub_id = ?", (user_id,))
            finally:
                conn.close()
        if found is not None and found.active:
            _later(settings, name, {found.vault_email: False})
        return Response(status_code=204)

    @router.post("/accounts/{name}/sessions/revoke", status_code=204, dependencies=signed)
    def revoke(name: str) -> Response:
        # The app keeps no sessions of its own; the vaults' own sign-ins are the Bitwarden apps'.
        checked(name)
        return Response(status_code=204)

    @router.post("/accounts/{name}/sync", dependencies=signed)
    def sync(name: str) -> dict[str, Any]:
        if not settings.hub_url or not settings.app_credential:
            raise ProblemError(409, "no-hub", "STUDIO_HUB_URL and STUDIO_APP_CREDENTIAL aren't set")
        listed = _get_json(
            f"{settings.hub_url}/_hub/api/apps/{SLUG}/accounts/{quote(checked(name))}/users",
            settings.app_credential,
        )
        found = [UserDocument.model_validate(u) for u in listed.get("users", [])]
        changed: dict[str, bool] = {}
        with account(name):
            conn = store.connect(settings)
            try:
                before = {p.hub_id: p for p in store.everyone(conn)}
                keep = set()
                for doc in found:
                    person = store.upsert(
                        conn,
                        doc.id,
                        doc.userName,
                        doc.name.get("formatted", ""),
                        role_of(doc.role),
                        doc.active,
                    )
                    if person.active:
                        keep.add(person.hub_id)
                    old = before.get(doc.id)
                    if old is None or old.active != person.active:
                        changed[person.vault_email] = person.active
                with store.transaction(conn):
                    for hub_id, old in before.items():
                        if old.active and hub_id not in keep:
                            conn.execute("UPDATE people SET active = 0 WHERE hub_id = ?", (hub_id,))
                            changed[old.vault_email] = False
            finally:
                conn.close()
        _later(settings, name, changed)
        return {"users": len(keep)}

    @router.get("/accounts/{name}/local-users", dependencies=signed)
    def local_users(name: str) -> dict[str, Any]:
        """People who signed in to the app itself, to bring into StudioHub: never any here (only
        StudioHub signs people in to Passwords)."""
        checked(name)
        return {"data": []}

    @router.delete("/accounts/{name}/local-users/{local_id}", status_code=204, dependencies=signed)
    def delete_local(name: str, local_id: str) -> Response:
        checked(name)
        return Response(status_code=204)

    @router.get("/accounts/{name}/settings", dependencies=signed)
    def get_shared_settings(name: str) -> dict[str, Any]:
        """The business settings it keeps: none (its vault mail goes out through StudioHub)."""
        checked(name)
        return {"version": 0, "settings": {}}

    @router.put("/accounts/{name}/settings", dependencies=signed)
    def put_shared_settings(name: str) -> dict[str, Any]:
        checked(name)
        return {"version": 0, "settings": {}}

    @router.get("/accounts/{name}/stats", dependencies=signed)
    def stats(name: str) -> dict[str, Any]:
        with account(checked(name)):
            conn = store.connect(settings)
            try:
                people = [p for p in store.everyone(conn) if p.active]
            finally:
                conn.close()
            made = vaults.made(settings, [p.vault_email for p in people])
        return {"stats": {"vaults": sum(1 for v in made.values() if v.get("set_up"))}}

    return router
