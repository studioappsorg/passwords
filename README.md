# Passwords

A password manager for the business, run by [StudioHub](https://github.com/studioappsorg/studio_hub).

- **Autofill everywhere** with Bitwarden's official browser extensions and phone apps, talking to
  the business's own server.
- **Only the person can read their vault.** It's encrypted on their own device with their master
  password, which never leaves it.
- **Signed in with StudioHub.** Whoever the owner gives Passwords to in StudioHub has a vault; take
  it away and their vault is switched off at once (kept, not deleted).
- The server is [Vaultwarden](https://github.com/dani-garcia/vaultwarden), unmodified (AGPL-3.0),
  bundled in the image and run on 127.0.0.1 only.

Install it from StudioHub's app catalog. Design: [docs/Passwords-Design.md](docs/Passwords-Design.md).

## Licence

MIT (see LICENSE), for this app's own code. Vaultwarden, in the image, is AGPL-3.0; its source is
named in `/usr/share/doc/vaultwarden/SOURCE` in the image.
