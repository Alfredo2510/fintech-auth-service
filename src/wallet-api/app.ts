import { randomUUID } from 'node:crypto';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import helmet from 'helmet';
import { createRemoteJWKSet, type JWTVerifyGetKey } from 'jose';
import { ACR, SCOPES } from '../config.js';
import { createAuth, stepUpChallenge } from './auth-middleware.js';

const ROOT = path.resolve(import.meta.dirname, '../..');
const AMOUNT = /^[1-9][0-9]{0,15}$/;

export interface WalletApiOptions {
  issuer: string;
  audience: string;
  stepUpThreshold: bigint;
  /** Defaults to the issuer's /jwks endpoint. */
  jwks?: JWTVerifyGetKey;
}

/**
 * A small resource server: it never sees passwords, it only trusts signed access tokens.
 * The wallet data is fake on purpose; the point of this repo is the authorization logic.
 */
export function buildWalletApi(options: WalletApiOptions) {
  const requireAuth = createAuth({
    issuer: options.issuer,
    audience: options.audience,
    jwks: options.jwks ?? createRemoteJWKSet(new URL(`${options.issuer}/jwks`), { cooldownDuration: 30_000, cacheMaxAge: 10 * 60_000 }),
  });
  const balances = new Map<string, bigint>();
  const balanceOf = (sub: string) => balances.get(sub) ?? 2_500_000n;

  const app = express();
  app.disable('x-powered-by');
  app.use(
    helmet({
      contentSecurityPolicy: { directives: { 'connect-src': ["'self'", options.issuer] } },
    }),
  );
  app.use(express.json({ limit: '10kb' }));

  // Demo single-page app that runs the Authorization Code + PKCE flow in the browser.
  app.get('/demo/config.json', (_req, res) => res.json({ issuer: options.issuer, clientId: 'wallet-web', passkeyAcr: ACR.PASSKEY }));
  app.use('/demo', express.static(path.join(ROOT, 'public/demo')));
  app.get('/healthz', (_req, res) => res.json({ status: 'ok' }));

  app.get('/wallets/me', requireAuth({ user: true, scopes: [SCOPES.WALLET_READ] }), (req, res) => {
    const auth = req.auth!;
    res.json({ owner: auth.sub, currency: 'MXN', balance: balanceOf(auth.sub).toString(), signed_in_with: auth.acr });
  });

  // Attribute-based check: a customer can only read their own wallet; support and admins can read any.
  app.get('/wallets/:ownerId', requireAuth({ user: true, scopes: [SCOPES.WALLET_READ] }), (req, res) => {
    const auth = req.auth!;
    const ownerId = String(req.params.ownerId);
    const staff = auth.roles.includes('admin') || auth.roles.includes('support');
    if (ownerId !== auth.sub && !staff) {
      return res.status(403).json({ error: 'forbidden', error_description: 'You can only access your own wallet' });
    }
    res.json({ owner: ownerId, currency: 'MXN', balance: balanceOf(ownerId).toString() });
  });

  app.post('/payments', requireAuth({ user: true, scopes: [SCOPES.PAYMENTS_WRITE] }), (req, res) => {
    const auth = req.auth!;
    const { amount, to } = req.body ?? {};
    if (typeof amount !== 'string' || !AMOUNT.test(amount) || typeof to !== 'string' || !to) {
      return res.status(400).json({ error: 'invalid_request', error_description: 'Send {"amount": "<minor units>", "to": "<recipient>"}' });
    }
    const value = BigInt(amount);
    // Step-up authentication: big payments need a phishing-resistant login (passkey).
    if (value > options.stepUpThreshold && auth.acr !== ACR.PASSKEY) {
      return stepUpChallenge(res, ACR.PASSKEY, `Payments above ${options.stepUpThreshold} require signing in with a passkey`);
    }
    if (value > balanceOf(auth.sub)) return res.status(422).json({ error: 'insufficient_funds' });
    balances.set(auth.sub, balanceOf(auth.sub) - value);
    res.status(201).json({ id: `pay_${randomUUID()}`, status: 'accepted', amount, to, authorized_with: auth.acr });
  });

  // Role-based check (RBAC).
  app.get('/admin/stats', requireAuth({ user: true, roles: ['admin'] }), (_req, res) => {
    res.json({ wallets_with_activity: balances.size });
  });

  // Machine-to-machine endpoint: only the payments worker (client credentials) may call it.
  app.post('/internal/settlements', requireAuth({ machine: true, scopes: [SCOPES.SETTLEMENTS_WRITE] }), (req, res) => {
    res.status(201).json({ id: `stl_${randomUUID()}`, status: 'scheduled', requested_by: req.auth!.clientId });
  });

  app.use((error: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if ((error as { type?: string }).type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'invalid_request', error_description: 'Malformed JSON' });
    }
    console.error(error);
    res.status(500).json({ error: 'server_error' });
  });

  return app;
}
