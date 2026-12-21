"""Signing in to a vault with StudioHub (docs/Passwords-Design.md §3.2).

The app is the OpenID Connect sign-in provider for its own Vaultwardens (vaults.py), so a person
opens their vault without a second account: StudioHub says who they are, and their master
password, which never leaves their device, unlocks it.

Two halves:

- **Vaultwarden's calls** (discovery, keys, token, userinfo) come from the same container, at
  `http://127.0.0.1:<port>/_sso/<account>/...`. The issuer is that address, so the vault never has
  to reach the public address from inside. The account is in the path because these calls don't
  come through StudioHub's gateway (app.py lets 127.0.0.1 reach these paths, and only these).
- **Authorize** is the person's browser, through the gateway with their StudioHub sign-in
  (GET /sso/authorize). It gives Vaultwarden a one-use code, for two minutes, bound to the PKCE
  challenge, the nonce and the vault's own callback address.

Each account's vault has its own client secret and signing key, kept in the account's folder
(not in the vault's folder).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .config import Settings
from .store import read_or_make

CLIENT_ID = "studiohub"
IDENTIFIER = "00000000-01DC-01DC-01DC-000000000000"
"""The "SSO identifier": Vaultwarden has one sign-in setup, and this is the placeholder it answers
with and expects back (its FAKE_SSO_IDENTIFIER). The web vault and newer apps fill it in themselves
from the email address; any other value makes choosing a master password fail."""
INTERNAL = "/_sso"
CODE_SECONDS = 120
TOKEN_SECONDS = 300


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def folder(settings: Settings) -> Path:
    path = settings.folder / "sign-in"
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def client_secret(settings: Settings) -> str:
    return read_or_make(folder(settings) / "client.secret").decode()


def _key(settings: Settings) -> rsa.RSAPrivateKey:
    path = folder(settings) / "signing-key.pem"
    if not path.exists():
        made = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = made.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(pem)
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    assert isinstance(key, rsa.RSAPrivateKey)
    return key


def _kid(public: rsa.RSAPublicKey) -> str:
    der = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return _b64(hashlib.sha256(der).digest()[:12])


def jwks(settings: Settings) -> dict[str, Any]:
    public = _key(settings).public_key()
    numbers = public.public_numbers()
    size = (numbers.n.bit_length() + 7) // 8
    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": _kid(public),
                "n": _b64(numbers.n.to_bytes(size, "big")),
                "e": _b64(numbers.e.to_bytes(3, "big")),
            }
        ]
    }


def _sign(settings: Settings, claims: dict[str, Any]) -> str:
    key = _key(settings)
    header = {"alg": "RS256", "typ": "JWT", "kid": _kid(key.public_key())}
    signing_input = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
    signature = key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input}.{_b64(signature)}"


# ---------------------------------------------------------------------------- addresses


def account_key(settings: Settings) -> str:
    return settings.account_name


def issuer(settings: Settings) -> str:
    """Where Vaultwarden finds this app, from inside the container."""
    return f"http://127.0.0.1:{settings.port}{INTERNAL}/{account_key(settings)}"


def vault_callback(settings: Settings) -> str:
    return f"{settings.public_url}/vault/identity/connect/oidc-signin"


def authorize_endpoint(settings: Settings) -> str:
    return f"{settings.public_url}/sso/authorize"


def discovery(settings: Settings) -> dict[str, Any]:
    base = issuer(settings)
    return {
        "issuer": base,
        "authorization_endpoint": authorize_endpoint(settings),
        "token_endpoint": f"{base}/token",
        "userinfo_endpoint": f"{base}/userinfo",
        "jwks_uri": f"{base}/jwks",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "profile", "email", "offline_access"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "code_challenge_methods_supported": ["S256"],
        "grant_types_supported": ["authorization_code"],
        "claims_supported": ["sub", "email", "email_verified", "name", "preferred_username"],
    }


def environment(settings: Settings) -> dict[str, str]:
    """Vaultwarden's sign-in settings (added to vaults.environment)."""
    return {
        "SSO_ENABLED": "true",
        "SSO_ONLY": "false",  # apps already signed in with email and master password carry on
        "SSO_AUTHORITY": issuer(settings),
        "SSO_CLIENT_ID": CLIENT_ID,
        "SSO_CLIENT_SECRET": client_secret(settings),
        "SSO_SCOPES": "email profile",
        "SSO_PKCE": "true",
        "SSO_AUTH_ONLY_NOT_SESSION": "true",
        "SSO_SIGNUPS_MATCH_EMAIL": "true",
        "SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION": "false",
        "SSO_CLIENT_CACHE_EXPIRATION": "0",
    }


# ---------------------------------------------------------------------------- codes and tokens


@dataclass
class Grant:
    account: str
    sub: str
    email: str
    name: str
    nonce: str
    challenge: str
    redirect_uri: str
    expires: float


class Codes:
    """One-use codes and short-lived access tokens, in memory: a code lasts two minutes, and a
    restart only means signing in again."""

    def __init__(self) -> None:
        self._codes: dict[str, Grant] = {}
        self._tokens: dict[str, Grant] = {}
        self._lock = threading.Lock()

    def _sweep(self, now: float) -> None:
        for store in (self._codes, self._tokens):
            for k in [k for k, g in store.items() if g.expires < now]:
                del store[k]

    def issue(self, grant: Grant) -> str:
        code = secrets.token_urlsafe(32)
        with self._lock:
            self._sweep(time.time())
            self._codes[code] = grant
        return code

    def redeem(self, code: str) -> Grant | None:
        with self._lock:
            grant = self._codes.pop(code, None)
        return grant if grant and grant.expires >= time.time() else None

    def token(self, grant: Grant) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._tokens[token] = Grant(**{**grant.__dict__, "expires": time.time() + TOKEN_SECONDS})
        return token

    def holder(self, token: str) -> Grant | None:
        with self._lock:
            grant = self._tokens.get(token)
        return grant if grant and grant.expires >= time.time() else None


CODES = Codes()


def pkce_ok(challenge: str, verifier: str | None) -> bool:
    if not challenge:
        return verifier is None or verifier == ""
    if not verifier:
        return False
    made = _b64(hashlib.sha256(verifier.encode()).digest())
    return hmac.compare_digest(made, challenge)


def id_token(settings: Settings, grant: Grant) -> str:
    now = int(time.time())
    return _sign(
        settings,
        {
            "iss": issuer(settings),
            "sub": grant.sub,
            "aud": CLIENT_ID,
            "iat": now,
            "exp": now + TOKEN_SECONDS,
            "auth_time": now,
            "nonce": grant.nonce,
            "email": grant.email,
            "email_verified": True,  # StudioHub vouches for it
            "name": grant.name,
            "preferred_username": grant.name,
        },
    )


def claims(grant: Grant) -> dict[str, Any]:
    return {
        "sub": grant.sub,
        "email": grant.email,
        "email_verified": True,
        "name": grant.name,
        "preferred_username": grant.name,
    }


def secret_ok(settings: Settings, given: str) -> bool:
    return bool(given) and hmac.compare_digest(given.encode(), client_secret(settings).encode())
