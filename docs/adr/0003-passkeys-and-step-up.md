# ADR 0003 — Passkeys as the strong factor, with step-up for risky actions

**Status:** accepted

## Context
Passwords get phished, reused and stuffed. SMS codes can be intercepted (SIM swap is common in Mexico).
Passkeys (WebAuthn / FIDO2) are bound to the site's origin, so a look-alike domain cannot use them,
and the private key never leaves the user's device or password manager.

Forcing passkeys on every user on day one would hurt adoption, though.

## Decision
- Users can sign in with a password or a passkey. After a password login, users without a passkey are
  **offered** one (the "upgrade" pattern used by large consumer apps).
- Two assurance levels, sent as the `acr` claim:
  - `urn:fintech:loa:1` — password (`amr: ["pwd"]`)
  - `urn:fintech:loa:2` — passkey with user verification (`amr: ["hwk", "user"]`)
- The wallet API applies **step-up authentication** ([RFC 9470](https://www.rfc-editor.org/rfc/rfc9470)):
  payments above a threshold with a `loa:1` token get
  `401 WWW-Authenticate: Bearer error="insufficient_user_authentication", acr_values="urn:fintech:loa:2"`.
  The client then sends the user back to `/auth` with `acr_values=urn:fintech:loa:2&prompt=login`, and the
  login page only offers the passkey.
- WebAuthn settings: discoverable credentials (`residentKey: required`), `userVerification: required`,
  attestation `none` (privacy-friendly; no device model tracking). The WebAuthn user handle is random,
  never the email. Challenges are single-use, expire in 5 minutes and are bound to the login interaction.
- The signature counter is stored and updated on every login.

## Consequences
- Low-risk actions stay frictionless; risky ones require a phishing-resistant factor.
- Account recovery for users who lose every passkey still needs a process (email + identity check),
  which is out of scope here.
