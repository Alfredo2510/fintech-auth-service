import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { WORKER_SECRET, decodeJwt, passwordLogin, startStack, type Stack, type Tokens } from './helpers/stack.js';
import { json } from './helpers/browser.js';

describe('Wallet API (resource server)', () => {
  let stack: Stack;
  let ana: Tokens;
  let admin: Tokens;
  let worker: string;

  beforeAll(async () => {
    stack = await startStack();
    ana = (await passwordLogin(stack, 'ana@example.com', 'wallet-demo-2027')).tokens;
    admin = (await passwordLogin(stack, 'admin@example.com', 'admin-demo-2027')).tokens;
    const res = await fetch(`${stack.issuer}/token`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: `Basic ${Buffer.from(`payments-worker:${WORKER_SECRET}`).toString('base64')}`,
      },
      body: new URLSearchParams({ grant_type: 'client_credentials', scope: 'settlements:write' }),
    });
    worker = (await json(res)).access_token;
  });
  afterAll(async () => {
    await stack.close();
  });

  const api = (path: string, token?: string, init: RequestInit = {}) =>
    fetch(`${stack.walletUrl}${path}`, {
      ...init,
      headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    });

  it('answers 401 with a WWW-Authenticate challenge when no token is sent', async () => {
    const res = await api('/wallets/me');
    expect(res.status).toBe(401);
    expect(res.headers.get('www-authenticate')).toBe('Bearer realm="wallet-api"');
  });

  it('rejects a token whose payload was tampered with', async () => {
    const [header, payload, signature] = ana.access_token.split('.');
    const forged = JSON.parse(Buffer.from(payload!, 'base64url').toString());
    forged.roles = ['admin'];
    const token = `${header}.${Buffer.from(JSON.stringify(forged)).toString('base64url')}.${signature}`;
    const res = await api('/admin/stats', token);
    expect(res.status).toBe(401);
    expect(res.headers.get('www-authenticate')).toContain('error="invalid_token"');
  });

  it('rejects an ID token used as an access token', async () => {
    const res = await api('/wallets/me', ana.id_token);
    expect(res.status).toBe(401);
  });

  it('rejects "alg: none" tokens', async () => {
    const claims = decodeJwt(ana.access_token);
    const unsigned = `${Buffer.from(JSON.stringify({ alg: 'none', typ: 'at+jwt' })).toString('base64url')}.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.`;
    expect((await api('/wallets/me', unsigned)).status).toBe(401);
  });

  it('returns the caller wallet with a valid token', async () => {
    const res = await api('/wallets/me', ana.access_token);
    expect(res.status).toBe(200);
    expect(await json(res)).toMatchObject({ owner: decodeJwt(ana.access_token).sub, currency: 'MXN' });
  });

  it('lets customers read only their own wallet (ABAC) while admins can read any', async () => {
    const anaId = String(decodeJwt(ana.access_token).sub);
    const adminId = String(decodeJwt(admin.access_token).sub);
    expect((await api(`/wallets/${anaId}`, ana.access_token)).status).toBe(200);
    expect((await api(`/wallets/${adminId}`, ana.access_token)).status).toBe(403);
    expect((await api(`/wallets/${anaId}`, admin.access_token)).status).toBe(200);
  });

  it('enforces roles (RBAC) on admin endpoints', async () => {
    expect((await api('/admin/stats', ana.access_token)).status).toBe(403);
    expect((await api('/admin/stats', admin.access_token)).status).toBe(200);
  });

  it('accepts small payments with a password login', async () => {
    const res = await api('/payments', ana.access_token, { method: 'POST', body: JSON.stringify({ amount: '50000', to: 'shop_1' }) });
    expect(res.status).toBe(201);
    expect(await json(res)).toMatchObject({ status: 'accepted', authorized_with: 'urn:fintech:loa:1' });
  });

  it('asks for step-up authentication (RFC 9470) on large payments', async () => {
    const res = await api('/payments', ana.access_token, { method: 'POST', body: JSON.stringify({ amount: '1500000', to: 'landlord' }) });
    expect(res.status).toBe(401);
    const challenge = res.headers.get('www-authenticate')!;
    expect(challenge).toContain('error="insufficient_user_authentication"');
    expect(challenge).toContain('acr_values="urn:fintech:loa:2"');
  });

  it('keeps machine and user endpoints apart', async () => {
    const settlement = await api('/internal/settlements', worker, { method: 'POST', body: '{}' });
    expect(settlement.status).toBe(201);
    expect(await json(settlement)).toMatchObject({ requested_by: 'payments-worker' });

    expect((await api('/internal/settlements', ana.access_token, { method: 'POST', body: '{}' })).status).toBe(403);
    expect((await api('/wallets/me', worker)).status).toBe(403);
  });

  it('reports a missing scope with insufficient_scope', async () => {
    const res = await api('/payments', worker, { method: 'POST', body: JSON.stringify({ amount: '1', to: 'x' }) });
    expect(res.status).toBe(403);
    expect(res.headers.get('www-authenticate')).toContain('error="insufficient_scope"');
  });
});
