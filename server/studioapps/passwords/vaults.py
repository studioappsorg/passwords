"""The vaults: Vaultwarden, unmodified, one for each StudioHub account (docs/Passwords-Design.md §3).

Vaultwarden (AGPL-3.0, github.com/dani-garcia/vaultwarden) is a server the official Bitwarden
apps and browser extensions talk to. Every password is encrypted on the person's own device with
a key made from their master password, which never leaves it: the server, and so this app, only
ever holds encrypted data. Each account's Vaultwarden is started the first time it's needed and
reached at `<the app's address>/vault` (proxy.py).

Locked down:

- only people StudioHub gives Passwords to can make a vault: there's no Create account; a vault is
  made by signing in with StudioHub (sso.py), which vouches for the person and their email;
- its admin pages answer only this app, on 127.0.0.1, with a key only it holds (the proxy never
  passes them on). The app uses them for one thing: switching a vault off when its person loses
  Passwords, and back on if they're given it again. No invitations to outside addresses, no
  changing the account's email address, no password hints;
- website icons are never fetched by the server (closing the server-side request bugs reported
  in 2026), and sign-ins are rate limited by the visitor's real address;
- its mail comes to this app (vaultmail.py), which sends it on through StudioHub only to people
  who have Passwords.
"""

from __future__ import annotations

import json
import logging
import os
import signal
import sqlite3
import subprocess
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from . import sso
from .config import Settings, account
from .store import read_or_make

log = logging.getLogger("passwords")


def vault_dir(settings: Settings) -> Path:
    return settings.folder / "vault"


@dataclass
class Ports:
    web: int
    mail: int


def ports_for(settings: Settings) -> Ports:
    """This account's two ports, kept so they stay the same from start to start."""
    book = settings.install_dir / "ports.json"
    book.parent.mkdir(parents=True, exist_ok=True)
    try:
        known: dict[str, int] = json.loads(book.read_text()) if book.exists() else {}
    except (OSError, ValueError):
        known = {}
    name = settings.account_name
    if name not in known:
        known[name] = settings.first_port + 2 * len(known)
        book.write_text(json.dumps(known))
    return Ports(known[name], known[name] + 1)


def environment(settings: Settings, ports: Ports) -> dict[str, str]:
    """Vaultwarden's settings: everything above, by its own environment variables."""
    folder = vault_dir(settings)
    return {
        "DATA_FOLDER": str(folder),
        "DATABASE_URL": f"sqlite://{folder / 'db.sqlite3'}",
        "WEB_VAULT_FOLDER": settings.vaultwarden_web,
        "WEB_VAULT_ENABLED": "true",
        "ROCKET_ADDRESS": "127.0.0.1",
        "ROCKET_PORT": str(ports.web),
        "DOMAIN": f"{settings.public_url}/vault",
        # New vaults only by signing in with StudioHub (sso.py): no Create account.
        "SIGNUPS_ALLOWED": "false",
        "SIGNUPS_VERIFY": "false",
        "SSO_SIGNUPS_ALLOWED": "true",
        "INVITATIONS_ALLOWED": "false",
        "EMAIL_CHANGE_ALLOWED": "false",
        "PASSWORD_HINTS_ALLOWED": "false",
        "SHOW_PASSWORD_HINT": "false",
        # The admin pages: for this app only (see `set_access`), with a key it alone holds.
        "ADMIN_TOKEN": admin_hash(settings),
        "ADMIN_SESSION_LIFETIME": "5",
        # The server never fetches anything a vault names.
        "DISABLE_ICON_DOWNLOAD": "true",
        "ICON_SERVICE": "internal",
        "HTTP_REQUEST_BLOCK_NON_GLOBAL_IPS": "true",
        # Its mail comes to this app, which sends it on through StudioHub (vaultmail.py).
        "SMTP_HOST": "127.0.0.1",
        "SMTP_PORT": str(ports.mail),
        "SMTP_SECURITY": "off",
        "SMTP_FROM": "passwords@studiohub.invalid",
        "SMTP_FROM_NAME": "Passwords",
        "SMTP_TIMEOUT": "15",
        # The visitor's own address (the proxy passes it on), for the sign-in limits and the log.
        "IP_HEADER": "X-Real-IP",
        "LOGIN_RATELIMIT_SECONDS": "60",
        "LOGIN_RATELIMIT_MAX_BURST": "10",
        "ORG_EVENTS_ENABLED": "true",
        "EMERGENCY_ACCESS_ALLOWED": "true",
        "TRASH_AUTO_DELETE_DAYS": "30",
        "LOG_LEVEL": "warn",
        "LOG_FILE": str(folder / "vaultwarden.log"),
        "EXTENDED_LOGGING": "true",
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "TZ": os.environ.get("TZ", "UTC"),
        **sso.environment(settings),
    }


@dataclass
class Vault:
    """One account's Vaultwarden."""

    key: str
    ports: Ports
    proc: subprocess.Popen[bytes] | None = None
    started_at: float = 0.0
    used_at: float = 0.0
    open_sockets: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)

    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.ports.web}"


class VaultsUnavailable(RuntimeError):
    """A vault can't be used: Vaultwarden isn't installed, or it didn't start."""


class Vaults:
    """Every account's Vaultwarden, started when first needed."""

    def __init__(self) -> None:
        self._vaults: dict[str, Vault] = {}
        self._lock = threading.Lock()

    def available(self, settings: Settings) -> bool:
        return bool(settings.vaultwarden_bin) and Path(settings.vaultwarden_bin).exists()

    def ensure(self, settings: Settings) -> Vault:
        """This account's Vaultwarden, running (started now if it wasn't)."""
        key = settings.account_name
        with self._lock:
            vault = self._vaults.get(key)
            if vault is None:
                vault = self._vaults[key] = Vault(key, ports_for(settings))
        vault.used_at = time.monotonic()
        with vault.lock:
            if vault.running():
                return vault
            if not self.available(settings):
                raise VaultsUnavailable("Vaultwarden isn't installed on this server")
            from . import vaultmail

            vaultmail.listen(settings, vault.ports.mail)
            folder = vault_dir(settings)
            folder.mkdir(parents=True, exist_ok=True)
            os.chmod(folder, 0o700)
            out = open(folder / "console.log", "ab")  # noqa: SIM115
            vault.proc = subprocess.Popen(
                [settings.vaultwarden_bin],
                env=environment(settings, vault.ports),
                cwd=folder,
                stdout=out,
                stderr=subprocess.STDOUT,
                start_new_session=os.name != "nt",
            )
            out.close()
            vault.started_at = time.monotonic()
            log.info("Vault started for %s (pid %s, port %s)", key, vault.proc.pid, vault.ports.web)
        if not wait_until_ready(vault, settings):
            raise VaultsUnavailable("The vault didn't start. See vault/console.log in the app's data.")
        return vault

    def _stop(self, vault: Vault) -> None:
        with vault.lock:
            proc = vault.proc
            if proc is None or proc.poll() is not None:
                return
            try:
                os.killpg(proc.pid, signal.SIGTERM) if os.name != "nt" else proc.terminate()
                proc.wait(20)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                proc.kill()
            log.info("Vault stopped for %s", vault.key)

    def stop(self, name: str | None = None) -> None:
        """One account's (or, with none, every) Vaultwarden stopped."""
        with self._lock:
            chosen = [v for k, v in self._vaults.items() if name is None or k == name]
        for vault in chosen:
            self._stop(vault)

    def stop_idle(self, minutes: int) -> int:
        """Stop the vaults nobody has used for `minutes` (none with an app still connected)."""
        if minutes <= 0:
            return 0
        cutoff = time.monotonic() - minutes * 60
        with self._lock:
            idle = [
                v for v in self._vaults.values() if v.running() and v.used_at < cutoff and not v.open_sockets
            ]
        for vault in idle:
            self._stop(vault)
        return len(idle)


VAULTS = Vaults()


def admin_key(settings: Settings) -> str:
    return read_or_make(settings.folder / "sign-in" / "admin.secret").decode()


def admin_hash(settings: Settings) -> str:
    """Vaultwarden is given only a hash of the key (Argon2id)."""
    from argon2 import PasswordHasher

    return PasswordHasher().hash(admin_key(settings))


def _admin(settings: Settings, vault: Vault) -> httpx.Client:
    client = httpx.Client(base_url=f"{vault.base}{settings.base_path}/vault/admin", timeout=20)
    answer = client.post("/", data={"token": admin_key(settings)})
    if "VW_ADMIN" not in client.cookies:
        client.close()
        raise VaultsUnavailable(f"The vault's admin pages refused the app ({answer.status_code})")
    return client


def set_access(settings: Settings, vault: Vault, email: str, allowed: bool) -> bool:
    """The vault under this email switched on or off (off: signed out everywhere at once).
    False when there's no vault for it."""
    client = _admin(settings, vault)
    try:
        found = client.get(f"/users/by-mail/{email.lower()}")
        if found.status_code == 404:
            return False
        found.raise_for_status()
        user = found.json()
        if bool(user.get("userEnabled", True)) == allowed:
            return True
        uid = user["id"]
        if allowed:
            client.post(f"/users/{uid}/enable", json={}).raise_for_status()
        else:
            client.post(f"/users/{uid}/disable", json={}).raise_for_status()
            client.post(f"/users/{uid}/deauth", json={}).raise_for_status()
        log.info("Vault %s for %s", "back on" if allowed else "off", email)
        return True
    finally:
        client.close()


def review(settings: Settings, name: str, emails: dict[str, bool]) -> None:
    """Vaults switched on or off to match who has Passwords (best effort; logged). Nothing to do
    for someone with no vault yet: they can only make one while they have Passwords."""
    with account(name):
        if not emails or not made(settings, list(emails)):
            return
        try:
            vault = VAULTS.ensure(settings)
            for email, allowed in emails.items():
                set_access(settings, vault, email, allowed)
        except (VaultsUnavailable, httpx.HTTPError) as exc:
            log.warning("Couldn't update who can use their vault: %s", exc)


def made(settings: Settings, emails: list[str]) -> dict[str, dict[str, object]]:
    """The vaults made under these emails: whether each is switched on, has its master password
    set, and when it was last used. Read straight from the vault's database (read-only):
    nothing read is a password."""
    path = vault_dir(settings) / "db.sqlite3"
    if not path.exists() or not emails:
        return {}
    found: dict[str, dict[str, object]] = {}
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
        try:
            marks = ",".join("?" for _ in emails)
            query = (
                "SELECT email, enabled, length(akey) > 0,"
                " (SELECT max(updated_at) FROM devices WHERE devices.user_uuid = users.uuid)"
                f" FROM users WHERE lower(email) IN ({marks})"
            )
            for email, enabled, ready, active in conn.execute(query, [e.lower() for e in emails]):
                found[str(email).lower()] = {
                    "enabled": bool(enabled),
                    "set_up": bool(ready),
                    "last_used": f"{str(active).replace(' ', 'T')[:19]}Z" if active else None,
                }
        finally:
            conn.close()
    except sqlite3.Error as exc:
        log.warning("Couldn't read the vault's list of people: %s", exc)
    return found


def wait_until_ready(vault: Vault, settings: Settings, timeout: float = 30) -> bool:
    deadline = time.monotonic() + timeout
    url = f"{vault.base}{settings.base_path}/vault/alive"
    while time.monotonic() < deadline:
        if not vault.running():
            return False
        try:
            urllib.request.urlopen(url, timeout=2)  # our own vault, on 127.0.0.1
            return True
        except urllib.error.HTTPError:
            return True
        except (urllib.error.URLError, ConnectionError, TimeoutError, OSError):
            time.sleep(0.3)
    return False
