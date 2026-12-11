# Fintech Auth Service

[![CI](https://github.com/Alfredo2510/fintech-auth-service/actions/workflows/ci.yml/badge.svg)](https://github.com/Alfredo2510/fintech-auth-service/actions/workflows/ci.yml)
![Node](https://img.shields.io/badge/node-22%2B-339933)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178c6)
![License](https://img.shields.io/badge/license-MIT-blue)

**OAuth 2.0 / OpenID Connect authorization server with passkeys, plus a wallet API that authorizes requests with JWT access tokens, scopes, roles and step-up authentication.**

> 🇲🇽 [Leer en español](README.es.md)

Project **2 of 11** in my *Fintech Backend* series (one backend skill per repo, all in the same payments
domain). This one covers **authentication and authorization**.

| Login (password or passkey) | Passkey offer after password login | Demo client after a passkey step-up |
|---|---|---|
| ![Login](docs/images/login.png) | ![Passkey offer](docs/images/passkey-offer.png) | ![Demo](docs/images/demo-after-passkey.png) |

## What it demonstrates

| Topic | Implementation |
|---|---|
| **OAuth 2.0** | Authorization Code + **PKCE** (mandatory) for the browser app, **Client Credentials** for a backend worker, refresh tokens with **rotation and reuse detection**, revocation, introspection |
| **OpenID Connect** | Discovery, JWKS, ID tokens, `nonce`, `acr` / `amr`, userinfo, RP-initiated logout |
| **JWT** | RFC 9068 access tokens (`at+jwt`, ES256, 10 min), validated offline by the API with a cached remote JWKS; key rotation procedure |
| **Passkeys (WebAuthn)** | Registration and discoverable-credential login, user verification required, single-use challenges, signature counter, random user handle |
| **Authorization** | Scopes, RBAC (`roles`), ABAC (only your own wallet), user vs machine tokens, **step-up auth (RFC 9470)** for large payments |
| **Login security** | scrypt password hashing, NIST-style password policy, constant-time compare + dummy hash against user enumeration, login throttling, CSRF tokens, strict CSP |
| **Testing** | 31 tests incl. a **software WebAuthn authenticator**, full browser-less OAuth flows, tampered / `alg:none` / ID-token-as-access-token attacks, phishing-origin rejection |

## Architecture

```mermaid
sequenceDiagram
    autonumber
    participant U as User + browser
    participant C as Wallet web app (public client)
    participant A as Auth server :4000 (oidc-provider)
    participant W as Wallet API :4001 (resource server)
    C->>A: /auth?code_challenge=S256(verifier)&scope=wallet:read payments:write
    A->>U: Login page (password or passkey)
    U->>A: Credentials / WebAuthn assertion
    A->>C: redirect_uri?code=...&state=...
    C->>A: POST /token (code + code_verifier)
    A->>C: access_token (JWT, 10 min), id_token, refresh_token
    C->>W: GET /wallets/me (Bearer JWT)
    W->>A: GET /jwks (cached)
    W->>C: 200 wallet
    C->>W: POST /payments 15,000 MXN (token acr=loa:1)
    W->>C: 401 insufficient_user_authentication, acr_values=loa:2
    C->>A: /auth?acr_values=loa:2&prompt=login → passkey only
    A->>C: new tokens with acr=loa:2
    C->>W: POST /payments → 201
```

## Quick start

```bash
git clone https://github.com/Alfredo2510/fintech-auth-service.git
cd fintech-auth-service
npm install
npm run dev
```

Open **http://localhost:4001/demo/** and sign in with `ana@example.com` / `wallet-demo-2027`
(or `admin@example.com` / `admin-demo-2027`). After the password login you will be offered a passkey:
Chrome, Safari, Edge, 1Password, Bitwarden or your phone can create one. Then try:

1. **Pay 500.00 MXN** → accepted with a password login.
2. **Pay 15,000.00 MXN** → `401` step-up challenge.
3. **Re-authenticate with a passkey** → the login page only offers the passkey.
4. **Pay 15,000.00 MXN** again → accepted, `authorized_with: urn:fintech:loa:2`.
5. **Refresh token** → rotated; the old one is now useless.

### Machine-to-machine (client credentials)

```bash
TOKEN=$(curl -s -u payments-worker:dev-worker-secret-change-me \
  -d grant_type=client_credentials -d scope=settlements:write \
  http://localhost:4000/token | jq -r .access_token)

curl -s -X POST -H "Authorization: Bearer $TOKEN" http://localhost:4001/internal/settlements   # 201
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:4001/wallets/me                     # 403: user endpoint
```

## Endpoints

**Auth server** (`:4000`, issuer): `/.well-known/openid-configuration`, `/auth`, `/token`, `/jwks`, `/me`,
`/token/revocation`, `/token/introspection`, `/session/end`, plus the login UI under `/interaction/:uid`.

**Wallet API** (`:4001`):

| Method | Path | Requires |
|---|---|---|
| `GET` | `/wallets/me` | user token, `wallet:read` |
| `GET` | `/wallets/:ownerId` | user token, `wallet:read`, owner **or** role `admin` / `support` |
| `POST` | `/payments` | user token, `payments:write`; `acr=loa:2` above 10,000.00 MXN |
| `GET` | `/admin/stats` | user token, role `admin` |
| `POST` | `/internal/settlements` | machine token (client credentials), `settlements:write` |

Errors follow RFC 6750: `401` + `WWW-Authenticate: Bearer error="invalid_token"`, `403` + `insufficient_scope`,
and RFC 9470 `insufficient_user_authentication` for step-up.

## Security decisions

| Threat | Mitigation |
|---|---|
| Authorization code interception | PKCE S256 required for every client |
| Stolen refresh token | Rotation on every use; reuse revokes the whole grant |
| Token forgery / `alg` confusion | ES256 only, `alg` allow-list, `iss`/`aud`/`exp`/`typ` checked |
| ID token used against an API | `typ: at+jwt` required |
| Phishing | Passkeys are origin-bound; assertions for other origins are rejected (tested) |
| Credential stuffing / brute force | scrypt, throttling per email + IP, generic error message |
| Account enumeration | Same message and same hashing time for unknown emails |
| CSRF on login forms | SameSite cookies + HMAC token bound to the interaction |
| XSS on login pages | No inline scripts; CSP `script-src 'self'`; output escaping |
| Leaked signing key | Keys from env/secret manager; rotation procedure in [`src/keys.ts`](src/keys.ts) |

Design notes: [ADR 0001 — certified OIDC library](docs/adr/0001-certified-oidc-library.md) ·
[ADR 0002 — JWT access tokens](docs/adr/0002-jwt-access-tokens.md) ·
[ADR 0003 — passkeys and step-up](docs/adr/0003-passkeys-and-step-up.md) ·
[ADR 0004 — refresh token rotation](docs/adr/0004-refresh-token-rotation.md)

## Testing

```bash
npm test         # 31 tests, ~4 s, no browser needed
```

`test/helpers/virtual-authenticator.ts` is a small software authenticator that builds real WebAuthn
responses (ES256 key, CBOR attestation object, authenticator data flags, counter), so the passkey
ceremonies are tested end to end. The demo UI was also checked in headless Chrome with a CDP virtual authenticator.

## Project structure

```
src/
  auth-server/   oidc-provider policy, login interactions, passkeys (WebAuthn), views, CSRF
  wallet-api/    resource server: JWT validation middleware, scopes, roles, step-up
  users/         user store, scrypt passwords, login throttle
  keys.ts        signing keys and rotation
public/          login page scripts/styles and the demo SPA (Authorization Code + PKCE, no libraries)
test/            vitest suites + browser simulator + virtual authenticator
docs/adr/        design decisions
```

## Production checklist (not done here on purpose)

- Replace the in-memory stores (oidc-provider adapter, users, throttle) with Redis / Postgres.
- Serve everything over HTTPS with real domains; set `TRUST_PROXY=true` behind a load balancer.
- Provide `SIGNING_JWKS`, `COOKIE_KEYS`, `CSRF_SECRET`, `PAYMENTS_WORKER_SECRET` from a secret manager.
- Email verification and an account recovery process for users who lose their passkeys.
- Consider DPoP (sender-constrained tokens) for mobile clients.

## The Fintech Backend series

| # | Skill | Repo |
|---|---|---|
| 1 | API design (REST / gRPC) | [fintech-ledger-api](https://github.com/Alfredo2510/fintech-ledger-api) |
| 2 | Authentication & authorization | **fintech-auth-service** (this repo) |
| 3 | Databases (SQL, NoSQL, sharding, indexing) | [fintech-transactions-db](https://github.com/Alfredo2510/fintech-transactions-db) |
| 4–11 | Caching, events, concurrency, distributed systems, security, observability, cloud, AI | coming soon |

## License

MIT
