# ADR 0002 — Short-lived JWT access tokens validated locally by APIs

**Status:** accepted

## Context
APIs can validate tokens in two ways: call the auth server on each request (opaque token + introspection),
or verify a signed JWT locally. Payments APIs are latency-sensitive and must keep working if the auth server
has a short outage.

## Decision
- Access tokens for the wallet API are **JWTs following RFC 9068** (`typ: at+jwt`), selected with
  RFC 8707 resource indicators (`aud = https://api.wallet.local`).
- Signed with **ES256**. APIs fetch public keys from `/jwks` (cached; re-fetched when an unknown `kid` appears).
- APIs check: signature, `iss`, `aud`, `exp` (5 s clock tolerance), `typ: at+jwt`, algorithm allow-list,
  required claims. Checking `typ` stops an **ID token** from being replayed as an access token.
- **10-minute lifetime** limits the damage of a leaked token, since JWTs cannot be revoked individually.
  Long sessions use refresh tokens (see ADR 0004).
- Extra claims: `roles` (RBAC), `acr` / `amr` / `auth_time` (step-up decisions).

## Consequences
- No network call per request; APIs keep working during auth server blips.
- Revocation is not instant: a revoked session stays usable until the access token expires (≤ 10 min).
  For actions that cannot wait, use token introspection (enabled at `/token/introspection`).
- Claims in a JWT are readable by anyone holding it (signed, not encrypted): never put secrets or PII there.
