"""The app behind StudioHub, without a real vault: the gateway rule and its one exception, people,
signing in to a vault, the hub's calls, and the vault's mail."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import secrets
import smtplib
import time
from email.message import EmailMessage
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient
from studioapps.mail import Message

from studioapps.passwords import hub, sso, store, vaultmail, vaults
from studioapps.passwords.app import create_app
from studioapps.passwords.config import Settings, account

from .conftest import ACCOUNT, ACCOUNT_ID, BEN, OLIVE, as_, free_port, signed

BASE = "/passwords"


def test_only_the_gateway_gets_in(settings: Settings) -> None:
    gateway_only = dataclasses.replace(settings, gateway_ips=frozenset({"10.0.0.2"}))
    app = create_app(gateway_only)
    outsider = TestClient(app, client=("203.0.113.9", 4000))
    assert outsider.get(f"{BASE}/api/v1/me", headers=as_(OLIVE)).status_code == 403
    # The hub's own calls (signed) and the health check are the exceptions.
    assert outsider.get("/_studio/manifest").json()["slug"] == "passwords"
    assert outsider.get("/api/v1/health").status_code == 200


def test_the_vault_signs_people_in_from_inside_the_container_only(settings: Settings) -> None:
    """The vault calls the app on 127.0.0.1 with the account in the path. That gets past the
    gateway rule (the 403 that stopped Inbox 0.30's vault opening behind StudioHub); nothing else
    gets past it from there, and nothing reaches those paths from anywhere else."""
    gateway_only = dataclasses.replace(settings, gateway_ips=frozenset({"10.0.0.2"}))
    app = create_app(gateway_only)
    gateway = TestClient(app, client=("10.0.0.2", 4000))
    assert gateway.get(f"{BASE}/api/v1/me", headers=as_(OLIVE)).status_code == 200  # makes the account

    def from_(peer: str) -> TestClient:
        return TestClient(app, base_url=f"http://127.0.0.1:{settings.port}", client=(peer, 40000))

    local = from_("127.0.0.1")
    found = local.get(f"/_sso/{ACCOUNT}/.well-known/openid-configuration")
    assert found.status_code == 200, found.text
    assert found.json()["issuer"] == f"http://127.0.0.1:{settings.port}/_sso/{ACCOUNT}"
    assert found.json()["authorization_endpoint"] == "https://hub.example.test/passwords/sso/authorize"
    assert local.get(f"/_sso/{ACCOUNT}/jwks").json()["keys"]
    assert local.get("/_sso/nobody/jwks").status_code == 404
    # From here, only that: the rest of the app is still the gateway's alone.
    assert local.get(f"{BASE}/api/v1/me", headers=as_(OLIVE)).status_code == 403
    # And not from anywhere else, the gateway included.
    assert from_("203.0.113.9").get(f"/_sso/{ACCOUNT}/jwks").status_code == 403
    assert gateway.get(f"/_sso/{ACCOUNT}/jwks").status_code == 403


def test_me_and_what_the_apps_need(client: TestClient, settings: Settings) -> None:
    assert client.get(f"{BASE}/api/v1/me").status_code == 404  # no account named
    assert client.get(f"{BASE}/api/v1/me", headers=as_()).status_code == 401  # nobody signed in
    me = client.get(f"{BASE}/api/v1/me", headers=as_(BEN)).json()
    assert me["email"] == "ben@acme.example" and me["role"] == "user" and me["name"] == "Ben Baker"
    assert me["server"] == "https://hub.example.test/passwords/vault"
    assert me["identifier"] == sso.IDENTIFIER
    assert me["vault"] == {
        "email": "ben@acme.example", "made": False, "set_up": False, "switched_on": True, "last_used": None,
    }  # fmt: skip
    assert client.get(f"{BASE}/api/v1/people", headers=as_(BEN)).status_code == 403
    listed = client.get(f"{BASE}/api/v1/people", headers=as_(OLIVE)).json()["people"]
    assert [p["email"] for p in listed] == ["ben@acme.example", "olive@acme.example"]
    qr = client.get(f"{BASE}/api/v1/qr.svg", headers=as_(BEN))
    assert qr.status_code == 200 and qr.text.lstrip().startswith("<?xml")


def test_the_screen(client: TestClient) -> None:
    page = client.get(f"{BASE}/", headers=as_(OLIVE))
    assert page.status_code == 200
    assert '<base href="/passwords/">' in page.text and "/_hub/bar.js" in page.text
    assert client.get(f"{BASE}/people", headers=as_(OLIVE)).status_code == 200
    assert client.get(f"{BASE}/static/app.js", headers=as_(OLIVE)).status_code == 200
    assert client.get(f"{BASE}/static/../config.py", headers=as_(OLIVE)).status_code == 404
    # Outside the app's path: back to its start.
    moved = client.get("/elsewhere", follow_redirects=False)
    assert moved.status_code == 307 and moved.headers["location"] == f"{BASE}/"


def test_the_vaults_admin_pages_are_never_passed_on(client: TestClient) -> None:
    for path in (
        "/vault/admin",
        "/vault//admin",
        "/vault/%61dmin",
        "/vault/x/../admin",
        "/vault/Admin/users",
    ):
        assert client.get(f"{BASE}{path}", headers=as_()).status_code == 404, path


def test_no_vault_installed_says_so(client: TestClient, settings: Settings) -> None:
    if vaults.VAULTS.available(settings):
        pytest.skip("a vault is installed here")
    assert client.get(f"{BASE}/vault/alive", headers=as_()).status_code == 503
    assert client.get(f"{BASE}/api/v1/me", headers=as_(OLIVE)).json()["installed"] is False


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def test_signing_in_to_a_vault(client: TestClient, settings: Settings) -> None:
    """The vault's half of signing in, as Vaultwarden does it: authorize (the person's browser,
    signed in to StudioHub), then the token and userinfo (from inside the container)."""
    callback = "https://hub.example.test/passwords/vault/identity/connect/oidc-signin"
    verifier = secrets.token_urlsafe(48)
    asked = {
        "client_id": sso.CLIENT_ID, "redirect_uri": callback, "response_type": "code", "state": "s1",
        "nonce": "n1", "code_challenge": _b64(hashlib.sha256(verifier.encode()).digest()),
        "code_challenge_method": "S256", "scope": "openid email profile",
    }  # fmt: skip
    # Another vault's (or anyone's) address: refused here, sending the browser nowhere.
    wrong = client.get(f"{BASE}/sso/authorize", params={**asked, "redirect_uri": "https://evil.test/cb"},
                       headers=as_(BEN), follow_redirects=False)  # fmt: skip
    assert wrong.status_code == 400
    answer = client.get(f"{BASE}/sso/authorize", params=asked, headers=as_(BEN), follow_redirects=False)
    assert answer.status_code == 302, answer.text
    back = urlparse(answer.headers["location"])
    assert f"https://{back.netloc}{back.path}" == callback
    code = parse_qs(back.query)["code"][0]
    assert parse_qs(back.query)["state"] == ["s1"]

    local = TestClient(client.app, base_url=f"http://127.0.0.1:{settings.port}", client=("127.0.0.1", 1))
    with account(ACCOUNT):
        secret = sso.client_secret(settings)
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": callback,
            "client_id": sso.CLIENT_ID, "code_verifier": "wrong"}  # fmt: skip
    assert local.post(f"/_sso/{ACCOUNT}/token", data={**form, "client_secret": "nope"}).status_code == 401
    assert local.post(f"/_sso/{ACCOUNT}/token", data={**form, "client_secret": secret}).status_code == 400
    # A code is used once: that wrong verifier spent it.
    answer = client.get(f"{BASE}/sso/authorize", params=asked, headers=as_(BEN), follow_redirects=False)
    code = parse_qs(urlparse(answer.headers["location"]).query)["code"][0]
    basic = base64.b64encode(f"{sso.CLIENT_ID}:{secret}".encode()).decode()
    token = local.post(
        f"/_sso/{ACCOUNT}/token",
        data={**form, "code": code, "code_verifier": verifier},
        headers={"Authorization": f"Basic {basic}"},
    )
    assert token.status_code == 200, token.text
    tokens = token.json()
    part = tokens["id_token"].split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    assert (
        claims["email"] == "ben@acme.example" and claims["nonce"] == "n1" and claims["aud"] == sso.CLIENT_ID
    )
    info = local.get(
        f"/_sso/{ACCOUNT}/userinfo", headers={"Authorization": f"Bearer {tokens['access_token']}"}
    )
    assert info.json()["email"] == "ben@acme.example"


def test_the_hubs_calls(client: TestClient, settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    reviewed: list[tuple[str, dict[str, bool]]] = []
    monkeypatch.setattr(vaults, "review", lambda s, name, emails: reviewed.append((name, emails)))
    manifest = client.get("/_studio/manifest").json()
    assert manifest["public_paths"] == ["/vault/"] and manifest["contract"] == 2
    assert (
        client.post(f"/_studio/accounts/{ACCOUNT}/provision", json={"account_id": ACCOUNT_ID}).status_code
        == 401
    )
    made = client.post(f"/_studio/accounts/{ACCOUNT}/provision", json={"account_id": ACCOUNT_ID, "name": "Acme"},
                       headers=signed())  # fmt: skip
    assert made.status_code == 200, made.text

    person = {"id": BEN["id"], "userName": BEN["email"], "name": {"formatted": "Ben Baker"}, "role": "user"}
    assert (
        client.put(
            f"/_studio/accounts/{ACCOUNT}/users/{BEN['id']}", json=person, headers=signed()
        ).status_code
        == 200
    )
    # Taken away, then given back: the vault follows (in the background).
    assert (
        client.delete(f"/_studio/accounts/{ACCOUNT}/users/{BEN['id']}", headers=signed()).status_code == 204
    )
    assert (
        client.put(
            f"/_studio/accounts/{ACCOUNT}/users/{BEN['id']}", json=person, headers=signed()
        ).status_code
        == 200
    )
    deadline = time.monotonic() + 5
    while len(reviewed) < 3 and time.monotonic() < deadline:
        time.sleep(0.05)
    assert [r[1] for r in reviewed] == [
        {"ben@acme.example": True}, {"ben@acme.example": False}, {"ben@acme.example": True},
    ]  # fmt: skip
    # A new email in StudioHub: the vault stays under the one it was made with.
    person["userName"] = "ben@bakery.example"
    client.put(f"/_studio/accounts/{ACCOUNT}/users/{BEN['id']}", json=person, headers=signed())
    me = client.get(f"{BASE}/api/v1/me", headers=as_({**BEN, "email": "ben@bakery.example"})).json()
    assert me["email"] == "ben@bakery.example" and me["vault"]["email"] == "ben@acme.example"
    # What the hub asks every app: no local sign-ins to bring into StudioHub, no settings kept.
    assert client.get(f"/_studio/accounts/{ACCOUNT}/local-users", headers=signed()).json() == {"data": []}
    assert client.delete(f"/_studio/accounts/{ACCOUNT}/local-users/x", headers=signed()).status_code == 204
    assert client.get(f"/_studio/accounts/{ACCOUNT}/settings", headers=signed()).status_code == 200
    assert client.put(f"/_studio/accounts/{ACCOUNT}/settings", json={"version": 1, "settings": {}},
                      headers=signed()).status_code == 200  # fmt: skip
    assert client.get(f"/_studio/accounts/{ACCOUNT}/local-users").status_code == 401
    stats = client.get(f"/_studio/accounts/{ACCOUNT}/stats", headers=signed()).json()
    assert stats == {"stats": {"vaults": 0}}
    assert client.get(f"/_studio/accounts/{ACCOUNT}/stats").status_code == 401


def test_the_vaults_mail_goes_on_through_studiohub(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[Message] = []

    class Keep:
        def send(self, message: Message) -> None:
            sent.append(message)

    monkeypatch.setattr(vaultmail, "sender", lambda s, name: Keep())
    with account(ACCOUNT):
        conn = store.connect(settings)
        store.upsert(conn, "u_ben", "ben@bakery.example", "Ben", "user", True)
        conn.execute("UPDATE people SET vault_email = 'ben@acme.example'")
        store.upsert(conn, "u_gone", "gone@acme.example", "Gone", "user", False)
        conn.close()
        port = free_port()
        vaultmail.listen(settings, port)
    try:
        message = EmailMessage()
        message["From"] = "Passwords <passwords@studiohub.invalid>"
        message["Subject"] = "New device logged in"
        message.set_content("A new device signed in to your vault.")
        message.add_alternative("<p>A new device signed in to your vault.</p>", subtype="html")
        with smtplib.SMTP("127.0.0.1", port, timeout=10) as smtp:
            refused = smtp.sendmail(
                message["From"], ["ben@acme.example", "gone@acme.example"], message.as_bytes()
            )
            assert set(refused) == {"gone@acme.example"}
            with pytest.raises(smtplib.SMTPRecipientsRefused):
                smtp.sendmail(message["From"], ["someone@outside.example"], message.as_bytes())
    finally:
        vaultmail.stop()
    deadline = time.monotonic() + 5
    while not sent and time.monotonic() < deadline:
        time.sleep(0.05)
    assert [(m.to, m.subject, "new device" in m.text, bool(m.html)) for m in sent] == [
        ("ben@bakery.example", "New device logged in", True, True)
    ]


def test_quiet_vaults_are_stopped(settings: Settings) -> None:
    """Hosted hubs have one vault for every account: ones nobody's using are stopped."""

    class Running:
        def poll(self) -> Any:
            return None

        def wait(self, timeout: float) -> int:
            return 0

        pid = 0

    box = vaults.Vaults()
    with account(ACCOUNT):
        vault = vaults.Vault("acme", vaults.ports_for(settings))
    vault.proc = Running()  # type: ignore[assignment]
    vault.used_at = time.monotonic() - 3600
    box._vaults["acme"] = vault
    stopped: list[str] = []
    box._stop = lambda v: stopped.append(v.key)  # type: ignore[method-assign]
    vault.open_sockets = 1
    assert box.stop_idle(30) == 0  # an app is still connected
    vault.open_sockets = 0
    assert box.stop_idle(0) == 0  # not hosted: never
    assert box.stop_idle(30) == 1 and stopped == ["acme"]


def test_hub_role_and_who() -> None:
    assert hub.role_of("owner") == "owner" and hub.role_of("admin") == "user"
    assert hub.who({"x-studio-user": "u1"}) is None
