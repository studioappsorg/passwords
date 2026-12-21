"""Shared fixtures: the app as StudioHub's gateway reaches it, and the hub's signed calls.

Point PASSWORDS_TEST_VAULTWARDEN_BIN (and PASSWORDS_TEST_VAULTWARDEN_WEB, its web vault) at a
Vaultwarden to run the tests that use a real vault (CI takes it from the image the Dockerfile
copies it from); without it, they're skipped.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from studioapps.hub import HubKeys

from studioapps.passwords import hub, vaults
from studioapps.passwords.app import create_app
from studioapps.passwords.config import Settings

ACCOUNT = "acme"
ACCOUNT_ID = "acc_01JACMEBAKERY0000000000000"
OLIVE = {"id": "u_olive", "email": "olive@acme.example", "name": "Olive Owner", "role": "owner"}
BEN = {"id": "u_ben", "email": "ben@acme.example", "name": "Ben Baker", "role": "user"}

VAULTWARDEN_BIN = os.environ.get("PASSWORDS_TEST_VAULTWARDEN_BIN", "")
VAULTWARDEN_WEB = os.environ.get("PASSWORDS_TEST_VAULTWARDEN_WEB", "")

_HUB_KEY = Ed25519PrivateKey.generate()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def signed() -> dict[str, str]:
    """StudioHub's signed token for a call to this app."""
    head = _b64(json.dumps({"alg": "EdDSA", "kid": "test"}).encode())
    body = _b64(json.dumps({"aud": "passwords", "exp": int(time.time()) + 60}).encode())
    signature = _b64(_HUB_KEY.sign(f"{head}.{body}".encode()))
    return {"Authorization": f"Bearer {head}.{body}.{signature}"}


def _jwks(_: str) -> dict[str, Any]:
    raw = _HUB_KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "test", "x": _b64(raw)}]}


def as_(who: dict[str, str] | None = None, account: str = ACCOUNT) -> dict[str, str]:
    """The headers StudioHub's gateway adds: the account, and the person if signed in."""
    headers = {"X-Studio-Account": account, "X-Studio-Account-Id": ACCOUNT_ID}
    if who:
        headers.update({
            "X-Studio-User": who["id"], "X-Studio-Email": who["email"],
            "X-Studio-Name": quote(who["name"]), "X-Studio-Role": who["role"], "X-Studio-Csrf": "x",
        })  # fmt: skip
    return headers


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Settings]:
    monkeypatch.setattr(hub, "hub_keys", lambda s: HubKeys("http://hub.test", "passwords", _jwks))
    found = Settings(
        data_dir=tmp_path / "data",
        base_url="https://hub.example.test/passwords",
        gateway_ips=frozenset({"testclient", "127.0.0.1"}),
        port=free_port(),
        vaultwarden_bin=VAULTWARDEN_BIN,
        vaultwarden_web=VAULTWARDEN_WEB,
        first_port=free_port(),
    )
    yield found
    vaults.VAULTS.stop()


@pytest.fixture
def client(settings: Settings) -> TestClient:
    return TestClient(create_app(settings), base_url="https://hub.example.test")
