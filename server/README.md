# Passwords: server

The Passwords app for StudioHub: FastAPI, with Vaultwarden run beside it (see
[docs/Passwords-Design.md](../docs/Passwords-Design.md)).

```sh
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy
PASSWORDS_TEST_VAULTWARDEN_BIN=/path/to/vaultwarden PASSWORDS_TEST_VAULTWARDEN_WEB=/path/to/web-vault pytest -q
```

Without a Vaultwarden the tests that need a real vault are skipped.
