import { createHash, randomBytes } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { buildAuthServer } from '../../src/auth-server/app.js';
import { generateSigningKey } from '../../src/keys.js';
import { InMemoryUserStore, seedDemoUsers } from '../../src/users/user-store.js';
import { buildWalletApi } from '../../src/wallet-api/app.js';
import { Browser, csrfFrom } from './browser.js';

export const API_AUDIENCE = 'https://api.wallet.local';
export const WORKER_SECRET = 'test-worker-secret';

async function listen(server: Server): Promise<number> {
  await new Promise<void>((resolve) => server.listen(0, resolve));
  return (server.address() as AddressInfo).port;
}

/** Boots the auth server and the wallet API on random ports, wired together like production. */
export async function startStack() {
  const authHttp = createServer();
  const walletHttp = createServer();
  const issuer = `http://localhost:${await listen(authHttp)}`;
  const walletUrl = `http://localhost:${await listen(walletHttp)}`;
  const redirectUri = `${walletUrl}/demo/callback.html`;

  const users = new InMemoryUserStore();
  await seedDemoUsers(users);

  const auth = buildAuthServer({
    issuer,
    users,
    jwks: { keys: [await generateSigningKey()] },
    cookieKeys: [randomBytes(32).toString('hex')],
    csrfSecret: randomBytes(32).toString('hex'),
    apiAudience: API_AUDIENCE,
    walletWebRedirectUris: [redirectUri],
    paymentsWorkerSecret: WORKER_SECRET,
    log: () => undefined,
  });
  authHttp.on('request', auth.app);
  walletHttp.on('request', buildWalletApi({ issuer, audience: API_AUDIENCE, stepUpThreshold: 1_000_000n }));

  return {
    issuer,
    walletUrl,
    redirectUri,
    users,
    async close() {
      authHttp.closeAllConnections();
      walletHttp.closeAllConnections();
      await Promise.all([new Promise((r) => authHttp.close(r)), new Promise((r) => walletHttp.close(r))]);
    },
  };
}

export type Stack = Awaited<ReturnType<typeof startStack>>;

export interface Tokens {
  access_token: string;
  id_token: string;
  refresh_token?: string;
  expires_in: number;
  token_type: string;
  scope: string;
}

/** Starts an authorization request with PKCE and returns the first rendered page (the login page). */
export async function beginAuthorization(stack: Stack, browser: Browser, extra: Record<string, string> = {}) {
  const verifier = randomBytes(32).toString('base64url');
  const state = randomBytes(16).toString('base64url');
  const nonce = randomBytes(16).toString('base64url');
  const params = new URLSearchParams({
    client_id: 'wallet-web',
    response_type: 'code',
    redirect_uri: stack.redirectUri,
    scope: 'openid email profile offline_access wallet:read payments:write',
    prompt: 'consent',
    state,
    nonce,
    code_challenge: createHash('sha256').update(verifier).digest('base64url'),
    code_challenge_method: 'S256',
    ...extra,
  });
  const url = `${stack.issuer}/auth?${params}`;
  const { page, callback } = await browser.follow(await browser.get(url), url, stack.redirectUri);
  if (!page) throw new Error(`Expected a login page, got callback ${callback}`);
  const uid = /\/interaction\/([^/?#]+)/.exec(page.url)?.[1];
  if (!uid) throw new Error(`Not an interaction page: ${page.url}`);
  return { verifier, state, nonce, uid, page };
}

export async function exchangeCode(stack: Stack, callback: URL, verifier: string): Promise<Tokens> {
  const res = await fetch(`${stack.issuer}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: callback.searchParams.get('code')!,
      redirect_uri: stack.redirectUri,
      client_id: 'wallet-web',
      code_verifier: verifier,
    }),
  });
  if (!res.ok) throw new Error(`Token exchange failed: ${res.status} ${await res.text()}`);
  return (await res.json()) as Tokens;
}

/** Full password login (skipping the passkey offer when shown) and code exchange. */
export async function passwordLogin(stack: Stack, email: string, password: string, browser = new Browser()) {
  const { verifier, state, uid, page } = await beginAuthorization(stack, browser);
  const loginUrl = `${stack.issuer}/interaction/${uid}/login`;
  let result = await browser.follow(
    await browser.postForm(loginUrl, { email, password, csrf: csrfFrom(page.html) }),
    loginUrl,
    stack.redirectUri,
  );
  if (result.page?.url.endsWith('/passkey-offer')) {
    const skipUrl = `${stack.issuer}/interaction/${uid}/passkey/skip`;
    result = await browser.follow(await browser.postForm(skipUrl, { csrf: csrfFrom(result.page.html) }), skipUrl, stack.redirectUri);
  }
  if (!result.callback) throw new Error(`Login did not reach the callback: ${result.page?.status} ${result.page?.url}`);
  expectState(result.callback, state);
  return { tokens: await exchangeCode(stack, result.callback, verifier), browser };
}

function expectState(callback: URL, state: string) {
  if (callback.searchParams.get('state') !== state) throw new Error('state mismatch');
}

export function decodeJwt(token: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(token.split('.')[1]!, 'base64url').toString());
}
