# ADR 0001 — Use a certified OpenID Connect library, own only the policy

**Status:** accepted

## Context
OAuth 2.0 and OpenID Connect have many subtle rules: redirect URI matching, PKCE, code replay,
token binding to clients, refresh rotation, `nonce`, `state`, discovery, key rotation, logout.
Hand-written authorization servers are a classic source of account-takeover bugs.

## Decision
Use [`oidc-provider`](https://github.com/panva/node-oidc-provider), an OpenID Certified™ server for Node.js,
mounted inside Express. This repo owns:

- **Policy** (`src/auth-server/oidc-config.ts`): clients, scopes, token lifetimes, JWT access token
  format, extra claims, PKCE always on, refresh rotation, CORS per client.
- **The login experience** (`src/auth-server/interactions.ts`): password and passkey login, sign-up,
  passkey enrolment, first-party consent, CSRF, throttling.
- **The resource server** (`src/wallet-api`): how APIs validate tokens and authorize requests.

## Consequences
- Protocol correctness comes from a certified implementation; reviews focus on our policy.
- oidc-provider keeps state (sessions, codes, grants) through an adapter. The in-memory adapter used here
  must be replaced by Redis or a database before running more than one instance.
