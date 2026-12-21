# Passwords: design

*21 Dec 2026. A Studio App of its own, run by StudioHub. It replaces the Passwords tool that was
part of Inbox up to 0.30 and was taken out in 0.31.*

---

## 1. What it is

A password manager for the business, for everyone StudioHub gives it to:

- **Autofill everywhere.** People fill passwords and passkeys into websites and apps with
  **Bitwarden's** official browser extensions (Chrome, Safari, Firefox, Edge) and phone apps
  (iPhone, Android). These come from the app stores, are independently audited, and talk to the
  business's own server, not Bitwarden's.
- **The server is Vaultwarden**, unmodified (AGPL-3.0). It is lightweight, widely used, and
  compatible with the Bitwarden apps. The app pins its version and is re-released whenever
  Vaultwarden has a security fix.
- **Only the person can read their vault.** Everything is encrypted on their own device with their
  master password, which never leaves it. The server, StudioHub and the other apps only ever hold
  encrypted data. Nobody, not the owner and not support, can open a vault whose master password is
  forgotten. People can name an **emergency contact** in their vault (Bitwarden's emergency
  access), who can ask for access to it after a waiting period.
- **Shared passwords** between people use Bitwarden's own sharing (organisations and collections),
  as the Bitwarden apps provide it.

### 1.1 Why a separate app, not part of Inbox

- **Its own container, updates and tests.** A problem in Passwords never holds up Inbox's releases,
  and the reverse.
- **Optional.** Owners who don't want a password manager don't install it.
- **It doesn't need mail.** A business can use Passwords without Inbox.

### 1.2 What changed from Inbox's version

| Inbox 0.30 | Passwords app |
|---|---|
| The web vault shown in a frame inside Inbox: the main way in, and clunky | **The Bitwarden extension and apps are the main way in.** The Passwords screen gets each person connected to them. The web vault stays available in its own tab. |
| Signed in with Inbox | Signed in with **StudioHub**, like every other app |
| Owner chose who has Passwords in Inbox's Settings | **StudioHub decides**: whoever the owner gives the Passwords app to has it |
| Vault mail delivered into the person's Inbox mailbox | Vault mail (sign-in codes, emergency access) sent through the hub's **sending** settings, to the person's email |

---

## 2. What people see

### 2.1 The Passwords screen (`/passwords/`)

Opened from StudioHub's app switcher, or from the Passwords button on Inbox's toolbar (§6).
It is built in three steps, with each step ticked off as it's done:

1. **Make your vault.** A button: *Set up my vault*. It opens the web vault in a new tab, already
   signed in with StudioHub. The person chooses a master password, and their vault is made.
2. **Install Bitwarden on this computer.** It detects the browser and shows the right extension's
   store link, with a picture of where the extension's settings are.
3. **Connect it to your business.** It shows the **server address** to paste into the extension or
   app (*Self-hosted* › *Server URL*), with a Copy button, and the **SSO identifier** for
   *Use single sign-on*, also with Copy. On a phone, it shows the App Store or Google Play link
   instead, and a QR code of the server address for scanning from a computer.

Below the steps:

- **Open my vault** (the web vault, in a new tab);
- the **phone apps**, with QR codes;
- **Forgot your master password?** A plain explanation: nobody can open the vault without it; an
  emergency contact, if one was set up, can ask for access; otherwise the passwords in it are lost.

### 2.2 For the owner

- **People:** each person given Passwords, and whether their vault is set up. There are no
  passwords here, only *vault made: yes / no* and when it was last used.
- **Shared passwords:** a short how-to for Bitwarden organisations ("make one for the business,
  add people, put shared logins in collections").
- No other settings in version 0.1.

---

## 3. How it works

### 3.1 Inside the container

```
StudioHub gateway (Caddy, HTTPS)
  └─ /passwords/…  →  Passwords app (Python, FastAPI) :8080
                         ├─ /            the Passwords screen (needs a StudioHub sign-in)
                         ├─ /api/v1/…    its API (needs a StudioHub sign-in)
                         ├─ /sso/authorize  signs a person in to their vault (needs a StudioHub sign-in)
                         └─ /vault/…     passed to Vaultwarden (public: the Bitwarden apps sign in themselves)
                               Vaultwarden, one per hub account, on 127.0.0.1 only
```

- **Server address for the Bitwarden apps:** `https://<hub address>/passwords/vault`.
- `public_paths` in the manifest: `["/vault/"]`. Everything else needs the hub's sign-in.
- Vaultwarden's **admin pages are never passed on.** The app reaches them on 127.0.0.1 with a key
  only it holds, to switch a vault off when its person loses access, and back on.
- **Website icons** are never fetched by the server. **Sign-in attempts** are rate limited by the
  visitor's real address. **Public sign-up** is off.
- **One Vaultwarden per hub account**, started when first needed. On a hosted hub, one that hasn't
  been used for 30 minutes is stopped, and starts again on the next request.
- **Data:** `<data>/<account>/passwords/vault/` (Vaultwarden's SQLite database, keys, attachments),
  in StudioHub's backups like every other app's data.

### 3.2 Signing in: StudioHub vouches for the person

The app is the **OpenID Connect provider** for its own Vaultwarden, the same design as Inbox 0.30:

- Vaultwarden, in the same container, calls the app on **127.0.0.1** to read its discovery document,
  keys, tokens and the person's details (`/_sso/<account>/…`).
- **Lesson from Inbox 0.30:** behind StudioHub, apps answer only the gateway. Those internal paths
  must also answer **127.0.0.1**, and nothing else may. This was the "403 Forbidden" in production.
  A test covers it: 127.0.0.1 reaches `/_sso/…` and nothing else; any other address reaches none of it.
- `/sso/authorize` is behind the hub's sign-in. The gateway's signed headers say who the person is,
  so the app issues a code for them. No second password is asked for.
- **SSO replaces only the account sign-in.** Unlocking the vault still needs the master password on
  the person's device. That's what keeps the server unable to read it.
- Each person's vault is under their **StudioHub email**. A vault account is made the first time
  they sign in through StudioHub.

### 3.3 People coming and going

- StudioHub tells the app when someone is **given or loses** Passwords (the same `/_studio` calls
  Inbox and the other apps use).
- **Loses access:** their vault is switched off at once; it is kept, not deleted.
- **Given access again:** switched back on.
- **Removed from the business:** the vault is switched off. The owner can delete it in People after
  30 days.

### 3.4 Vault mail

Vaultwarden sends a few emails: new-device sign-in notices, two-step codes, emergency access. It
sends them by SMTP to the app on 127.0.0.1. The app passes them on through the hub's **sending**
settings, branded with the hub's **branding**, only ever to people in the business.

---

## 4. Inbox

Inbox keeps a **Passwords button** on its toolbar:

- It shows only when the Passwords app is installed and the person has it. Inbox's page asks
  `/passwords/api/v1/me` (same address, through the gateway). If the answer isn't a yes, there's no
  button.
- It opens the Passwords app through StudioHub.
- It's marked when the person hasn't set up their vault yet.

Inbox can't show passwords themselves. They're encrypted with the person's master password, and
Inbox's server never has it.

---

## 5. Moving vaults from Inbox 0.30

Inbox 0.31 left existing vaults on disk at `<data>/<account>/inbox/passwords/`. Apps can't read
each other's folders, so the move is a one-off command run on the server, inside the Passwords
container (`passwords import-from-inbox <folder>`, after the old folder is copied in). It moves
the vault folder across while Passwords is stopped, and keeps each vault under the
email it already has. (Bitwarden derives the encryption key from the email, so an email can't
simply be renamed.) If no vaults were made with Inbox 0.30, nothing needs moving and this can be
skipped.

---

## 6. Build plan

| # | What | Done when |
|---|---|---|
| 1 | Repo: server (FastAPI) serving one page (no build step), Dockerfile with Vaultwarden 1.37.5, CI, Release workflow, MIT (Vaultwarden itself stays AGPL-3.0) | CI passes |
| 2 | StudioHub contract: manifest, provision, people given/removed, gateway headers, the 127.0.0.1 exception | Tests, including the 403 case |
| 3 | Vaultwarden per account, proxy for `/vault/`, SSO provider, mail through the hub's sending | End-to-end test with a real Vaultwarden: sign in through the "hub", make a vault, switch it off |
| 4 | The Passwords screen (§2.1) and the owner's People list | Looks right on desktop and phone |
| 5 | Inbox: toolbar button and status | Inbox release |
| 6 | Release 0.1.0, catalog entry, try it on wickedmail behind StudioHub | Signed in with the extension, a password saved and filled |

Not in 0.1: running without StudioHub (it would need its own sign-in), and the import command (§5)
unless there are vaults to move.
