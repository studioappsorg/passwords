"""Settings, from the environment StudioHub gives the app.

Passwords runs only behind StudioHub (STUDIO_HUB=on): the hub signs people in and says who may
use it. The data folder is the hub's: each account has its own folder, `<data>/<account>/passwords/`,
and what's for the whole install is in `<data>/_apps/passwords/`.
"""

from __future__ import annotations

import contextvars
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

APP_FOLDER = "passwords"

ACCOUNT_NAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
"""A hub account's username: lower case and DNS-safe, and its folder's name."""

CURRENT_ACCOUNT: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "passwords_account", default=None
)
"""The account the current request or job is for."""


class NoAccount(LookupError):
    """Something needed an account's data with no account named."""


@contextmanager
def account(name: str) -> Iterator[None]:
    """Work as `name` until the block ends."""
    if not ACCOUNT_NAME.match(name):
        raise ValueError(f"Not an account name: {name!r}")
    token = CURRENT_ACCOUNT.set(name)
    try:
        yield
    finally:
        CURRENT_ACCOUNT.reset(token)


def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    data_dir: Path
    base_url: str = "http://localhost:8080/passwords"
    """Where people reach the app, with its path (/passwords). On a hosted hub it holds {account}."""

    hub: bool = True
    base_path: str = "/passwords"
    gateway_ips: frozenset[str] = field(default_factory=frozenset)
    hub_url: str = ""
    app_credential: str = ""

    port: int = 8080
    """Where the app listens inside the container: its own Vaultwardens reach it here to sign
    people in (sso.py)."""

    vaultwarden_bin: str = ""
    """Vaultwarden. Set in the Docker image."""

    vaultwarden_web: str = "/usr/share/vaultwarden/web-vault"
    """Bitwarden's web vault, as Vaultwarden ships it."""

    first_port: int = 8095
    """The first of the 127.0.0.1 ports for the Vaultwardens (two each: the vault and its mail)."""

    idle_minutes: int = 0
    """Stop a vault nobody has used for this long (0: never). Set on hosted hubs, where there's
    one for every account."""

    @property
    def account_name(self) -> str:
        name = CURRENT_ACCOUNT.get()
        if not name:
            raise NoAccount("No account named")
        return name

    @property
    def folder(self) -> Path:
        """This account's folder."""
        return self.data_dir / self.account_name / APP_FOLDER

    @property
    def database_path(self) -> Path:
        return self.folder / "passwords.db"

    @property
    def install_dir(self) -> Path:
        """For the whole install (the hub's data folder's top level isn't the app's to write)."""
        return self.data_dir / "_apps" / APP_FOLDER

    @property
    def public_url(self) -> str:
        """This account's address for the app, e.g. https://hub.example.com/passwords."""
        return self.base_url.replace("{account}", CURRENT_ACCOUNT.get() or "").rstrip("/")

    @property
    def hosted(self) -> bool:
        return "{account}" in self.base_url

    def hub_accounts(self) -> list[str]:
        """Accounts with a folder here."""
        return sorted(
            p.parent.parent.name
            for p in self.data_dir.glob(f"*/{APP_FOLDER}/passwords.db")
            if ACCOUNT_NAME.match(p.parent.parent.name)
        )

    @classmethod
    def from_env(cls) -> Settings:
        base = os.environ.get("STUDIO_BASE_PATH", "/passwords").rstrip("/") or "/passwords"
        idle = os.environ.get("PASSWORDS_IDLE_MINUTES", "").strip()
        return cls(
            data_dir=Path(os.environ.get("PASSWORDS_DATA_DIR", "/data")),
            base_url=os.environ.get("PASSWORDS_BASE_URL", f"http://localhost:8080{base}").strip(),
            hub=_flag("STUDIO_HUB"),
            base_path=base,
            gateway_ips=frozenset(
                ip.strip() for ip in os.environ.get("STUDIO_GATEWAY_IPS", "").split(",") if ip.strip()
            ),
            hub_url=os.environ.get("STUDIO_HUB_URL", "").strip().rstrip("/"),
            app_credential=os.environ.get("STUDIO_APP_CREDENTIAL", "").strip(),
            port=int(os.environ.get("PASSWORDS_PORT", "8080") or 8080),
            vaultwarden_bin=os.environ.get("PASSWORDS_VAULTWARDEN_BIN", "").strip(),
            vaultwarden_web=os.environ.get(
                "PASSWORDS_VAULTWARDEN_WEB", "/usr/share/vaultwarden/web-vault"
            ).strip(),
            # Hosted: one vault per account, so ones not in use are stopped after half an hour.
            idle_minutes=int(idle)
            if idle.isdigit()
            else (30 if "{account}" in os.environ.get("PASSWORDS_BASE_URL", "") else 0),
        )
