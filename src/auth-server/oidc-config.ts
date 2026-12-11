import { errors, type Configuration, type JWK } from 'oidc-provider';
import { ACR, CLIENTS, SCOPES } from '../config.js';
import type { UserStore } from '../users/user-store.js';
import { errorPage } from './views.js';

export interface OidcConfigInput {
  users: UserStore;
  jwks: { keys: JWK[] };
  cookieKeys: string[];
  apiAudience: string;
  walletWebRedirectUris: string[];
  paymentsWorkerSecret: string;
}

/**
 * oidc-provider is an OpenID Certified™ implementation, so the protocol details
 * (PKCE, token endpoint, discovery, JWKS, refresh rotation, revocation) are not hand-rolled.
 * This file only decides the policy: which clients exist, what they may ask for,
 * how long tokens live and what goes inside the access token.
 */
export function buildOidcConfiguration(input: OidcConfigInput): Configuration {
  const { users, apiAudience } = input;
  const origins = input.walletWebRedirectUris.map((uri) => new URL(uri).origin);

  return {
    clients: [
      {
        // Browser SPA / mobile app: a public client, so no secret. PKCE protects the code instead.
        client_id: CLIENTS.WALLET_WEB,
        client_name: 'Fintech Wallet',
        application_type: 'web',
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        redirect_uris: input.walletWebRedirectUris,
        post_logout_redirect_uris: origins.map((o) => `${o}/demo/`),
        scope: `openid offline_access email profile ${SCOPES.WALLET_READ} ${SCOPES.PAYMENTS_WRITE}`,
      },
      {
        // Backend job that talks to the wallet API on its own behalf (no user involved).
        client_id: CLIENTS.PAYMENTS_WORKER,
        client_secret: input.paymentsWorkerSecret,
        token_endpoint_auth_method: 'client_secret_basic',
        grant_types: ['client_credentials'],
        response_types: [],
        redirect_uris: [],
        scope: SCOPES.SETTLEMENTS_WRITE,
      },
    ],
    clientDefaults: { id_token_signed_response_alg: 'ES256' },
    jwks: input.jwks,
    cookies: { keys: input.cookieKeys },

    scopes: ['openid', 'offline_access', 'email', 'profile', SCOPES.WALLET_READ, SCOPES.PAYMENTS_WRITE, SCOPES.SETTLEMENTS_WRITE],
    claims: { openid: ['sub'], email: ['email', 'email_verified'], profile: ['name'] },
    acrValues: [ACR.PASSWORD, ACR.PASSKEY],

    async findAccount(_ctx, sub) {
      const user = await users.findById(sub);
      if (!user) return undefined;
      return {
        accountId: user.id,
        async claims() {
          return { sub: user.id, email: user.email, email_verified: false, name: user.name };
        },
      };
    },

    features: {
      devInteractions: { enabled: false },
      clientCredentials: { enabled: true },
      introspection: { enabled: true },
      revocation: { enabled: true },
      // RFC 8707 resource indicators: access tokens for the wallet API are JWTs (RFC 9068)
      // with aud = apiAudience, so the API can validate them offline with the JWKS.
      resourceIndicators: {
        enabled: true,
        defaultResource: () => apiAudience,
        useGrantedResource: () => true,
        getResourceServerInfo(_ctx, resourceIndicator, client) {
          if (resourceIndicator !== apiAudience) throw new errors.InvalidTarget();
          return {
            audience: apiAudience,
            scope:
              client.clientId === CLIENTS.PAYMENTS_WORKER
                ? SCOPES.SETTLEMENTS_WRITE
                : `${SCOPES.WALLET_READ} ${SCOPES.PAYMENTS_WRITE}`,
            accessTokenTTL: 10 * 60,
            accessTokenFormat: 'jwt',
            jwt: { sign: { alg: 'ES256' } },
          };
        },
      },
    },

    // Extra claims inside JWT access tokens: roles for RBAC, acr/amr for step-up decisions.
    async extraTokenClaims(ctx, token) {
      if (token.kind !== 'AccessToken' || !token.accountId) return undefined;
      const user = await users.findById(token.accountId);
      const source = ctx.oidc.entities.AuthorizationCode ?? ctx.oidc.entities.RefreshToken;
      return {
        roles: user?.roles ?? [],
        acr: source?.acr,
        amr: source?.amr,
        auth_time: source?.authTime,
      };
    },

    interactions: { url: (_ctx, interaction) => `/interaction/${interaction.uid}` },
    pkce: { required: () => true },
    // Refresh token rotation: every use returns a new refresh token; reusing an old one revokes the whole grant.
    rotateRefreshToken: () => true,
    clientBasedCORS: (_ctx, origin, client) => client.redirectUris?.some((uri) => new URL(uri).origin === origin) ?? false,

    ttl: {
      AccessToken: 10 * 60,
      AuthorizationCode: 60,
      ClientCredentials: 10 * 60,
      IdToken: 60 * 60,
      Interaction: 10 * 60,
      RefreshToken: 14 * 24 * 60 * 60,
      Session: 14 * 24 * 60 * 60,
      Grant: 14 * 24 * 60 * 60,
    },

    async renderError(ctx, out) {
      ctx.type = 'html';
      ctx.body = errorPage('Something went wrong', out.error_description ?? out.error);
    },
  };
}
