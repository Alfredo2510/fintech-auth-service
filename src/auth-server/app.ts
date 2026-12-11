import path from 'node:path';
import express from 'express';
import Provider, { type JWK } from 'oidc-provider';
import type { UserStore } from '../users/user-store.js';
import { LoginThrottle } from '../users/login-throttle.js';
import { createCsrf } from './csrf.js';
import { interactionRouter } from './interactions.js';
import { buildOidcConfiguration } from './oidc-config.js';
import { PasskeyService } from './passkeys.js';

const ROOT = path.resolve(import.meta.dirname, '../..');

export interface AuthServerOptions {
  issuer: string;
  users: UserStore;
  jwks: { keys: JWK[] };
  cookieKeys: string[];
  csrfSecret: string;
  apiAudience: string;
  walletWebRedirectUris: string[];
  paymentsWorkerSecret: string;
  trustProxy?: boolean;
  log?: (event: string, data: Record<string, unknown>) => void;
}

export function buildAuthServer(options: AuthServerOptions) {
  const issuerUrl = new URL(options.issuer);
  const provider = new Provider(options.issuer, buildOidcConfiguration(options));
  provider.proxy = options.trustProxy ?? false;

  // Audit trail of security-relevant events (would go to your SIEM / log pipeline).
  const log = options.log ?? ((event, data) => console.log(JSON.stringify({ event, ...data })));
  provider.on('grant.success', (ctx) => log('grant.success', { client: ctx.oidc.client?.clientId, grant_type: ctx.oidc.params?.grant_type }));
  provider.on('grant.error', (ctx, error) => log('grant.error', { client: ctx.oidc.client?.clientId, error: error.message }));
  provider.on('grant.revoked', (_ctx, grantId) => log('grant.revoked', { grantId }));
  provider.on('server_error', (_ctx, error) => log('server_error', { error: error.message }));

  const passkeys = new PasskeyService(options.users, {
    id: issuerUrl.hostname,
    name: 'Fintech Wallet',
    origin: issuerUrl.origin,
  });

  const app = express();
  app.disable('x-powered-by');
  if (options.trustProxy) app.set('trust proxy', 1);

  app.use('/static', express.static(path.join(ROOT, 'public/auth'), { maxAge: '1h' }));
  app.get('/static/vendor/simplewebauthn-browser.js', (_req, res) =>
    res.sendFile(path.join(ROOT, 'node_modules/@simplewebauthn/browser/dist/bundle/index.umd.min.js')),
  );
  app.get('/healthz', (_req, res) => res.json({ status: 'ok' }));

  app.use(
    interactionRouter({
      provider,
      users: options.users,
      passkeys,
      throttle: new LoginThrottle(),
      csrf: createCsrf(options.csrfSecret),
      clientOrigins: options.walletWebRedirectUris.map((uri) => new URL(uri).origin),
    }),
  );

  // Everything else (/.well-known/openid-configuration, /auth, /token, /jwks, /me, ...) is oidc-provider.
  app.use(provider.callback());

  return { app, provider, passkeys };
}
