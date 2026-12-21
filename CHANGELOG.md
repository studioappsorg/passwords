# Changelog

## 0.1.1 (21 Dec 2026)

- **Answers StudioHub's set-up calls.** Installed, StudioHub asks every app for people who signed
  in to it directly (to bring them into StudioHub) and for the business settings it keeps. Passwords
  has neither, and now says so; before, it answered "not found", and StudioHub kept asking.

## 0.1.0 (21 Dec 2026)

First release: Passwords as its own StudioHub app (docs/Passwords-Design.md), taking over from
the Passwords tool that was part of Inbox up to 0.30.

- **The Bitwarden apps are the way in.** The Passwords screen takes each person through making
  their vault, installing Bitwarden in their browser or on their phone, and connecting it to the
  business's server (address and sign-in identifier with Copy buttons, and a QR code for phones).
- **Signed in with StudioHub.** No second account: the vault trusts StudioHub to say who someone
  is, and their master password, on their own device, unlocks it. The vault's own sign-in calls,
  from inside the container, are the only thing let in that doesn't come through StudioHub's
  gateway (the cause of "403 Forbidden" when opening Inbox 0.30's vault behind StudioHub).
- **Who has a vault is decided in StudioHub.** Taking Passwords away switches the person's vault
  off at once and signs it out everywhere; it's kept, and switched back on if they're given it again.
- **Owners see who has set up their vault** (People), never any passwords.
- **The vault's mail** (new sign-ins, two-step codes, emergency access) goes out through
  StudioHub, only to people who have Passwords.
- Vaultwarden 1.37.5, unmodified; on hosted hubs, a vault nobody has used for 30 minutes stops
  and starts again when next needed.
