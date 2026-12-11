# ADR 0004 — Refresh token rotation with reuse detection

**Status:** accepted

## Context
Public clients (SPAs, mobile apps) cannot keep a client secret, so a stolen refresh token would be enough
to mint access tokens for weeks.

## Decision
- Every refresh returns a **new** refresh token and invalidates the old one (`rotateRefreshToken: () => true`).
- If an already-used refresh token is presented again, the server assumes theft and **revokes the whole
  grant**: both the attacker's and the legitimate client's tokens stop working, and the user must sign in again.
  This is the behaviour recommended by the OAuth 2.0 Security Best Current Practice (RFC 9700).
- Refresh tokens are only issued when the client asks for `offline_access` (which, per OIDC, requires
  `prompt=consent`; first-party clients are auto-approved).

## Consequences
- A leaked refresh token has a short useful life, and its use is detectable (`grant.revoked` audit event).
- Clients must store the newest refresh token after every refresh, and handle a failed refresh by sending
  the user to log in again.
