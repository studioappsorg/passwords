"""Vaultwarden's email, sent on through StudioHub (docs/Passwords-Design.md §3.4).

Vaultwarden sends a few messages: a new device signed in, two-step sign-in codes, emergency access.
It sends them by SMTP to this app, on 127.0.0.1 only. The app hands each one to StudioHub, which
sends it with the business's own sending settings, and only to someone who has Passwords: mail to
any other address is refused here. A message is taken at once and sent in the background (the
vault won't carry on until its mail is taken), tried again for a few minutes if StudioHub is
busy. It goes to the person's StudioHub email (their vault may be under an older one).
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from email import message_from_bytes
from email.message import EmailMessage
from email.policy import default as policy
from typing import Any

from studioapps.mail import HubSender, MailError, Message

from . import store
from .config import APP_FOLDER, Settings, account

log = logging.getLogger("passwords")

MAX_BYTES = 2_000_000
_servers: dict[int, Any] = {}
_lock = threading.Lock()


def _hub_sender(settings: Settings, name: str) -> HubSender:
    return HubSender(settings.hub_url, APP_FOLDER, name, settings.app_credential)


sender = _hub_sender
"""How messages are sent (tests swap it for one that keeps them)."""


def recipient(settings: Settings, name: str, address: str) -> str | None:
    """Where mail to this vault address goes: its person's StudioHub email, while they have
    Passwords. None for anyone else."""
    with account(name):
        conn = store.connect(settings)
        try:
            found = store.by_vault_email(conn, address) or None
        finally:
            conn.close()
    if found is None or not found.active or not found.email:
        return None
    return found.email


def _parts(parsed: EmailMessage) -> tuple[str, str | None]:
    text, html = "", None
    plain = parsed.get_body(preferencelist=("plain",))
    rich = parsed.get_body(preferencelist=("html",))
    if plain is not None:
        text = str(plain.get_content())
    if rich is not None:
        html = str(rich.get_content())
    return text or "(This message is in HTML only.)", html


class _Handler:
    def __init__(self, settings: Settings, name: str) -> None:
        self.settings = settings
        self.name = name

    async def handle_RCPT(self, server: Any, session: Any, envelope: Any, address: str, options: Any) -> str:
        found = await asyncio.to_thread(recipient, self.settings, self.name, address)
        if not found:
            return "550 Not someone with Passwords here"
        envelope.rcpt_tos.append(address)
        return "250 OK"

    async def handle_DATA(self, server: Any, session: Any, envelope: Any) -> str:
        raw = envelope.original_content or envelope.content
        if isinstance(raw, str):
            raw = raw.encode()
        if len(raw) > MAX_BYTES:
            return "552 Too big"
        parsed = message_from_bytes(raw, _class=EmailMessage, policy=policy)
        subject = str(parsed.get("Subject", "Passwords"))
        text, html = _parts(parsed)
        for address in envelope.rcpt_tos:
            to = await asyncio.to_thread(recipient, self.settings, self.name, address)
            if to:
                message = Message(to=to, subject=subject, text=text, html=html, from_name="Passwords")
                threading.Thread(
                    target=_send, args=(self.settings, self.name, message), name="vault-mail", daemon=True
                ).start()
        # Taken: the vault carries on (it refuses to make a vault if its welcome can't be sent),
        # and the message goes on in the background, tried again for a few minutes if need be.
        return "250 Taken"


def _send(settings: Settings, name: str, message: Message, tries: int = 6, wait: float = 30) -> None:
    for attempt in range(tries):
        try:
            sender(settings, name).send(message)
            return
        except MailError as exc:
            if not exc.retry or attempt + 1 == tries:
                log.warning("Couldn't send the vault's message to %s: %s", message.to, exc)
                return
        except Exception as exc:
            log.warning("Couldn't send the vault's message to %s: %s", message.to, exc)
            return
        time.sleep(wait)


def listen(settings: Settings, port: int) -> None:
    """Start taking this account's vault mail on 127.0.0.1:port (once)."""
    from aiosmtpd.controller import Controller

    with _lock:
        if port in _servers:
            return
        controller = Controller(
            _Handler(settings, settings.account_name),
            hostname="127.0.0.1",
            port=port,
            data_size_limit=MAX_BYTES,
        )
        controller.start()
        _servers[port] = controller


def stop() -> None:
    with _lock:
        for controller in _servers.values():
            controller.stop()
        _servers.clear()
