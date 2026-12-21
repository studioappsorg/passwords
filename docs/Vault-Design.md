# Vault and My Vault: design

*21 Dec 2026. Replaces the Vaultwarden version, withdrawn because it didn't fit Studio Apps' design.
Built entirely in Studio Apps' own style.*

---

## 1. Two products, one core

| | **Vault**: business passwords, its own app | **My Vault**: personal passwords, in Inbox |
|---|---|---|
| What for | The business's logins: suppliers, bank, social media, Wi-Fi | A person's own passwords |
| Where | Its own app, installed from StudioHub's catalog | **My Vault** on Inbox's toolbar |
| Who controls it | **The owner**: collections, who sees what, recovery, activity | **Only the person**. No owner settings, no owner access, no recovery by anyone else |
| Belongs to | The business (StudioHub account) | The person's Inbox account (standalone or behind StudioHub) |
| Needs StudioHub | Yes | No: works the same in a standalone Inbox |

Both use the **same encryption core** (§2): one small, well-tested module, shared through the Studio Apps
UI kit, so it's written and reviewed once.

---

## 2. The core: two layers

As Gavin proposed:

| Layer | What it covers | Key | Who can read it |
|---|---|---|---|
| **1. System key** | **Everything**: names, websites, usernames, notes, bank details, and the already-locked secrets | The app's own key, on the server outside the database | The app, for anyone signed in with access. Protects data at rest, in backups and in a copied database. |
| **2. Passphrase** | **Secrets only**: passwords, PINs, card numbers, security answers, anything marked hidden | A key unlocked by the person's **passphrase**, in their **browser** | Only the people a secret is for, once they've unlocked |

A list is searchable and readable to whoever has access, but **seeing or copying a secret needs the
passphrase**. A stolen session, a curious admin, or the server itself can't read secrets.

**Layer 2 runs in the browser.** If the passphrase reached the server, the second layer would add little.
The browser does it (WebCrypto), and the server only ever stores secrets already locked. The passphrase
never leaves the person's device.

### 2.1 Keys

```
passphrase ──(Argon2id, in the browser)──► passphrase key
                                              │ unlocks
                                              ▼
                                   person's private key   (stored on the server, locked)
                                              │ unlocks
                                              ▼
                                   item key  (one per item with secrets)
                                              │ unlocks
                                              ▼
                                   the item's secret fields
```

- Each person has a key pair; the private key is stored locked with their passphrase key.
- Each item with secrets has its own random item key, locked for whoever may read it.
- In Inbox only the person holds item keys. In Vault, item keys are also locked for other
  people and for the business recovery key (§3.3).
- Standard building blocks only: Argon2id (a small audited library; WebCrypto has only PBKDF2),
  AES-256-GCM, ECDH P-256. Nothing invented. An outside review before businesses rely on it.

### 2.2 Shared by both

- **Item types** (fields marked 🔒 are layer 2):

  | Type | Fields |
  |---|---|
  | **Login** | Name, website(s), username, 🔒 password, 🔒 one-time code (TOTP) secret, notes |
  | **Bank account** | Name, bank, account name, BSB/sort code, account number, 🔒 online banking password, 🔒 PIN, notes |
  | **Card** | Name, cardholder, last four digits, expiry, 🔒 full number, 🔒 CVV, 🔒 PIN |
  | **Secure note** | Title, 🔒 text |
  | **Wi-Fi / device** | Name, network/device, 🔒 password |

  Publicly known or published details (bank account numbers, BSB, websites, usernames) are **not
  secrets**: layer 1 only. Any field can be marked hidden, moving it into layer 2.
- **Unlock** the first time a secret is shown or copied; **auto-lock** after 15 minutes idle (fixed) and when
  the tab closes. The unlocked key lives only in the page's memory.
- **Copy** clears the clipboard after 30 seconds. **Password generator** and strength check.
- **Import** from CSV (Chrome, Safari, Bitwarden, 1Password exports) and **export** (to a file the person
  keeps, encrypted with a passphrase they choose).

---

## 3. Vault: business passwords (StudioHub)

### 3.1 What people see

- **Collections**: *Suppliers*, *Banking*, *Social media*… The owner makes them and chooses who sees each,
  and whether they can edit.
- People see the collections they're given, unlock with **their Vault passphrase**, and
  copy or reveal secrets.
- First use: *Choose a passphrase*, then the collections an owner has shared.

### 3.2 For the owner

- **Set up**: makes the **business recovery key**, shown once to print or save.
- **Collections and who sees them**.
- **People**: who has set a passphrase, and when they last unlocked. No secrets.
- **Activity**: who revealed or copied which item, and when (names only).

### 3.3 Recovery and leaving

- **Recovery key**: every item key is also locked for it. Never stored by the server in a form it can use.
- **Forgotten passphrase**: the person sets a new one; an owner, with the recovery key, gives their
  collections back.
- **Someone leaves**: StudioHub takes their access, and their copies of item keys are deleted. Nothing is
  lost. The owner gets a list of the items they could see, marked *change this password*.

---

## 4. My Vault: personal passwords in Inbox

### 4.1 What people see

- **My Vault** on Inbox's toolbar, for everyone with an Inbox account, standalone or behind StudioHub.
- The same list, item screens, unlock, generator, import and export as §2.2, in Inbox's own look.
- **No owner involvement**: owners don't see it in Settings, can't turn it off for someone, can't see who
  uses it, and can't recover it.
- First use: *Choose a passphrase* and a **personal recovery code**, shown once, which the person keeps.

### 4.2 Recovery and leaving

- **Forgotten passphrase**: the person's own recovery code lets them set a new one. Without it, the vault
  can't be opened by anyone, and they start again.
- **Leaving the business**: personal passwords follow **the same retention rules as their email**. While
  their mail is kept (and forwarded, if the owner chooses), the vault is kept too, still locked; when the
  mailbox is deleted, so is the vault. Owners never get access to it, and it's never forwarded.
- **Behind StudioHub**: belongs to the person's Inbox account in that business's Inbox.

### 4.3 Where it lives

- In Inbox's own database for the account, with Inbox's existing system key (layer 1), so it's in Inbox's
  backups with everything else.
- Not in Vault, and not visible to it.

---

## 5. Build plan

| # | What | Done when |
|---|---|---|
| 1 | **Core**: encryption module in the UI kit, with known-answer tests, and tests proving the server never receives a passphrase or plain secret | Tests pass in CI |
| 2 | **My Vault in Inbox**: store and API, screens (list, item, unlock, generator, first use, recovery code), import and export | Inbox release; tried on wickedmail and a standalone Inbox |
| 3 | **Vault**: store and API, StudioHub contract (local-users and settings calls included), screens, collections, sharing | API tests and StudioHub's walls check |
| 4 | **Vault**: recovery key, people leaving, activity log | End-to-end test: share, leave, recover |
| 5 | Release Vault 0.1.0 and add it to the catalog | Tried on wickedmail |
| Later | Browser extension for autofill (both); live TOTP codes; passkeys; moving a personal item into a business collection | |

Inbox first: it's simpler (one person, no sharing), so the core is proven before the business app needs it.

---

## 6. Decided

- **Names**: **Vault** for the business app; **My Vault** on Inbox's toolbar.
- **Passphrase**: a passphrase of its own, separate from the sign-in password, and separate for My Vault
  and Vault.
- **Publicly known or published details** (bank account numbers, BSB, websites, usernames): not secrets,
  layer 1 only.
- **My Vault on leaving**: the same retention rules as email; deleted with the mailbox.
- **Exporting after leaving**: a one-off export page. When someone leaves, Inbox emails a link to the
  outside address they were invited with; the page opens with their My Vault passphrase and downloads
  their passwords. The link works once, and only during the retention time.
- **Auto-lock**: 15 minutes idle, fixed. Studio Apps uses sensible defaults rather than settings.

## 7. Status

On hold (21 Dec 2026): design agreed, development not started.
