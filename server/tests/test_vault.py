"""A real vault (Vaultwarden) behind the app, spoken to as the Bitwarden apps do.

Needs PASSWORDS_TEST_VAULTWARDEN_BIN (and PASSWORDS_TEST_VAULTWARDEN_WEB). A vault is made by
signing in with StudioHub (sso.py) and choosing a master password, as the web vault does (the key
made from it here, on "the device"); a login is saved in it, and the server only ever held it
encrypted. Taken off Passwords in StudioHub, the vault is switched off at once; given it back, on.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import threading
import time
import uuid
from collections.abc import Iterator
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest
import uvicorn
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from fastapi.testclient import TestClient

from studioapps.passwords import sso, vaultmail, vaults
from studioapps.passwords.app import create_app
from studioapps.passwords.config import Settings, account

from .conftest import ACCOUNT, BEN, VAULTWARDEN_BIN, as_, signed

pytestmark = pytest.mark.skipif(not VAULTWARDEN_BIN, reason="no Vaultwarden to run")

BASE = "/passwords"
SECRET = "Gate-code-7730-Swan!"


ITERATIONS = 600_000
SECRET = "Gate-code-7730-Swan!"


# ---------------------------------------------------------------------------- the device's half


def master_key(password: str, email: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), email.lower().encode(), ITERATIONS, 32)


def master_hash(key: bytes, password: str) -> str:
    return base64.b64encode(hashlib.pbkdf2_hmac("sha256", key, password.encode(), 1, 32)).decode()


def stretch(key: bytes) -> tuple[bytes, bytes]:
    enc = HKDFExpand(hashes.SHA256(), 32, b"enc").derive(key)
    mac = HKDFExpand(hashes.SHA256(), 32, b"mac").derive(key)
    return enc, mac


def enc_string(data: bytes, enc: bytes, mac: bytes) -> str:
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    encryptor = Cipher(algorithms.AES(enc), modes.CBC(iv)).encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()
    tag = hmac.new(mac, iv + ct, hashlib.sha256).digest()
    b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
    return f"2.{b64(iv)}|{b64(ct)}|{b64(tag)}"


class Device:
    """A Bitwarden app, as far as the server can tell."""

    def __init__(self, email: str, password: str) -> None:
        self.email = email
        self.password = password
        self.key = master_key(password, email)
        self.hash = master_hash(self.key, password)
        self.user_key = os.urandom(64)
        self.enc, self.mac = self.user_key[:32], self.user_key[32:]

    def keys(self) -> tuple[str, dict[str, str]]:
        """The user key sealed with the master key, and the key pair: made on the device."""
        enc, mac = stretch(self.key)
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_der = private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        private_der = private.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        return enc_string(self.user_key, enc, mac), {
            "publicKey": base64.b64encode(public_der).decode(),
            "encryptedPrivateKey": enc_string(private_der, self.enc, self.mac),
        }

    def registration(self, token: str) -> dict[str, Any]:
        sealed, pair = self.keys()
        return {
            "email": self.email, "emailVerificationToken": token, "masterPasswordHash": self.hash,
            "masterPasswordHint": None, "userSymmetricKey": sealed, "userAsymmetricKeys": pair,
            "kdf": 0, "kdfIterations": ITERATIONS,
        }  # fmt: skip

    def set_password(self) -> dict[str, Any]:
        """What the web vault sends when a person signed in with StudioHub chooses their master password."""
        sealed, pair = self.keys()
        return {
            "masterPasswordHash": self.hash, "masterPasswordHint": None, "key": sealed, "keys": pair,
            "kdf": 0, "kdfIterations": ITERATIONS, "orgIdentifier": sso.IDENTIFIER,
        }  # fmt: skip

    def seal(self, text: str) -> str:
        return enc_string(text.encode(), self.enc, self.mac)


# ---------------------------------------------------------------------------- the app, listening


@pytest.fixture
def live(settings: Settings) -> Iterator[TestClient]:
    """The app listening on its port, as in the container (the vault calls it there to sign people
    in), and a browser reaching it through StudioHub's gateway."""
    app = create_app(settings)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=settings.port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 20
    while not server.started:
        assert thread.is_alive() and time.monotonic() < deadline, "The app didn't start listening"
        time.sleep(0.05)
    with TestClient(app, base_url="https://hub.example.test") as browser:  # one event loop throughout
        yield browser
    server.should_exit = True
    thread.join(timeout=5)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sign_in_with_studiohub(client: TestClient, who: dict[str, str]) -> dict[str, Any]:
    """As the web vault does: the vault's authorize, the app's (signed in to StudioHub), back to
    the vault, then the vault's token for the code. Returns the vault's answer."""
    verifier = secrets.token_urlsafe(48)
    state = secrets.token_urlsafe(16)
    connector = "https://hub.example.test/passwords/vault/sso-connector.html"
    step = client.get(
        f"{BASE}/vault/identity/connect/authorize",
        params={
            "client_id": "web", "redirect_uri": connector, "response_type": "code",
            "scope": "api offline_access", "state": state, "response_mode": "query",
            "domain_hint": sso.IDENTIFIER,
            "code_challenge": _b64(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256",
        },
        headers=as_(), follow_redirects=False,
    )  # fmt: skip
    assert step.status_code in (302, 303, 307), step.text
    to_app = urlparse(step.headers["location"])
    assert f"https://{to_app.netloc}{to_app.path}" == "https://hub.example.test/passwords/sso/authorize", (
        to_app
    )
    step = client.get(f"{to_app.path}?{to_app.query}", headers=as_(who), follow_redirects=False)
    assert step.status_code == 302, step.text
    to_vault = urlparse(step.headers["location"])
    assert to_vault.path == f"{BASE}/vault/identity/connect/oidc-signin", step.headers["location"]
    step = client.get(f"{to_vault.path}?{to_vault.query}", headers=as_(), follow_redirects=False)
    assert step.status_code in (302, 303, 307), step.text
    back = urlparse(step.headers["location"])
    found = parse_qs(back.query)
    assert f"https://{back.netloc}{back.path}" == connector and found["state"] == [state], found
    answer = client.post(
        f"{BASE}/vault/identity/connect/token",
        data={
            "grant_type": "authorization_code", "code": found["code"][0], "code_verifier": verifier,
            "redirect_uri": connector, "scope": "api offline_access", "client_id": "web",
            "deviceType": "9", "deviceIdentifier": str(uuid.uuid4()), "deviceName": "chrome",
        },
        headers=as_(),
    )  # fmt: skip
    assert answer.status_code == 200, answer.text
    return dict(answer.json())


def sign_in_as_an_app(client: TestClient, address: str, device: Device) -> Any:
    return client.post(
        f"{BASE}/vault/identity/connect/token",
        data={
            "grant_type": "password", "username": address, "password": device.hash,
            "scope": "api offline_access", "client_id": "cli", "deviceType": "8",
            "deviceIdentifier": str(uuid.uuid4()), "deviceName": "test",
        },
        headers=as_(),
    )  # fmt: skip


def _wait_for(check: Any, timeout: float = 30) -> None:
    deadline = time.monotonic() + timeout
    while not check():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.2)


def test_a_vault_made_by_signing_in_with_studiohub(
    live: TestClient, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[Any] = []

    class Keep:
        def send(self, message: Any) -> None:
            sent.append(message)

    monkeypatch.setattr(vaultmail, "sender", lambda s, name: Keep())
    client = live
    address = BEN["email"]
    assert client.get(f"{BASE}/vault/alive", headers=as_()).status_code == 200
    # No Create account: a vault is made only by signing in with StudioHub.
    refused = client.post(
        f"{BASE}/vault/identity/accounts/register/send-verification-email",
        json={"email": address, "name": "Ben", "receiveMarketingEmails": False},
        headers=as_(),
    )
    assert refused.status_code >= 400

    # Signed in with StudioHub (no second account), then the master password chosen on the device.
    first = sign_in_with_studiohub(client, BEN)
    assert not first.get("Key"), first  # a new vault: no keys yet
    bearer = {**as_(), "Authorization": f"Bearer {first['access_token']}"}
    device = Device(address, "correct horse battery staple vault")
    chosen = client.post(
        f"{BASE}/vault/api/accounts/set-password", json=device.set_password(), headers=bearer
    )
    assert chosen.status_code == 200, chosen.text
    _wait_for(lambda: any(m.to == address for m in sent), 10)  # its welcome, through StudioHub
    me = client.get(f"{BASE}/api/v1/me", headers=as_(BEN)).json()["vault"]
    assert me["made"] and me["set_up"] and me["switched_on"]

    # Signing in again opens the same vault; so do the apps, with the master password.
    again = sign_in_with_studiohub(client, BEN)
    assert again.get("Key"), again
    signed_in = sign_in_as_an_app(client, address, device)
    assert signed_in.status_code == 200, signed_in.text
    bearer = {**as_(), "Authorization": f"Bearer {signed_in.json()['access_token']}"}
    profile = client.get(f"{BASE}/vault/api/accounts/profile", headers=bearer).json()
    assert profile["email"] == address
    login = {
        "type": 1, "encryptedFor": profile["id"], "name": device.seal("Studio gate"), "notes": None,
        "login": {"username": device.seal("frontdesk"), "password": device.seal(SECRET), "uris": None},
    }  # fmt: skip
    saved = client.post(f"{BASE}/vault/api/ciphers", json=login, headers=bearer)
    assert saved.status_code == 200, saved.text
    assert len(client.get(f"{BASE}/vault/api/sync", headers=bearer).json()["ciphers"]) == 1

    # The web vault, and the apps' live notifications, come through the app's address too.
    assert client.get(f"{BASE}/vault/", headers=as_()).status_code == 200
    token = signed_in.json()["access_token"]
    with client.websocket_connect(
        f"{BASE}/vault/notifications/hub?access_token={token}", headers=as_()
    ) as ws:
        ws.send_text('{"protocol":"messagepack","version":1}\x1e')
        answer = ws.receive()
        assert (answer.get("text") or answer.get("bytes", b"").decode()).startswith("{")

    # Taken off Passwords in StudioHub: the vault is off at once; given it back: on again.
    assert (
        client.delete(f"/_studio/accounts/{ACCOUNT}/users/{BEN['id']}", headers=signed()).status_code == 204
    )
    _wait_for(lambda: sign_in_as_an_app(client, address, device).status_code >= 400)
    assert client.get(f"{BASE}/vault/api/sync", headers=bearer).status_code == 401
    person = {"id": BEN["id"], "userName": address, "name": {"formatted": "Ben Baker"}, "role": "user"}
    assert (
        client.put(
            f"/_studio/accounts/{ACCOUNT}/users/{BEN['id']}", json=person, headers=signed()
        ).status_code
        == 200
    )
    _wait_for(lambda: sign_in_as_an_app(client, address, device).status_code == 200)

    # The server only ever had it encrypted.
    with account(ACCOUNT):
        folder = settings.folder
    raw = b"".join(p.read_bytes() for p in folder.rglob("*") if p.is_file())
    assert SECRET.encode() not in raw and b"Studio gate" not in raw and b"frontdesk" not in raw
    owner_view = client.get(f"{BASE}/api/v1/people", headers=as_({**BEN, "role": "owner"})).json()["people"]
    assert owner_view[0]["vault_set_up"] is True
    vaults.VAULTS.stop()
