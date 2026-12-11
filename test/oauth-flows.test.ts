import { createRemoteJWKSet, jwtVerify } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Browser, csrfFrom } from './helpers/browser.js';
import { API_AUDIENCE, WORKER_SECRET, beginAuthorization, decodeJwt, exchangeCode, passwordLogin, startStack, type Stack } from './helpers/stack.js';
import { json } from './helpers/browser.js';

describe('OAuth 2.0 / OpenID Connect flows', () => {
  let stack: Stack;
  beforeAll(async () => {
    stack = await startStack();
  });
  afterAll(async () => {
    await stack.close();
  });

  const tokenEndpoint = () => `${stack.issuer}/token`;
  const form = (body: Record<string, string>, headers: Record<string, string> = {}) =>
    fetch(tokenEndpoint(), {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
      body: new URLSearchParams(body),
    });

  it('publishes OIDC discovery metadata and a public-only JWKS', async () => {
    const discovery = await json(fetch(`${stack.issuer}/.well-known/openid-configuration`));
    expect(discovery).toMatchObject({
      issuer: stack.issuer,
      code_challenge_methods_supported: ['S256'],
      acr_values_supported: ['urn:fintech:loa:1', 'urn:fintech:loa:2'],
    });
    expect(discovery.grant_types_supported).toEqual(expect.arrayContaining(['authorization_code', 'refresh_token', 'client_credentials']));

    const jwks = await json(fetch(discovery.jwks_uri));
    expect(jwks.keys[0]).toMatchObject({ kty: 'EC', crv: 'P-256', alg: 'ES256', use: 'sig' });
    expect(jwks.keys[0].d).toBeUndefined(); // the private part never leaves the server
  });

  it('runs Authorization Code + PKCE and issues verifiable JWT access and ID tokens', async () => {
    const { tokens } = await passwordLogin(stack, 'ana@example.com', 'wallet-demo-2027');
    const jwks = createRemoteJWKSet(new URL(`${stack.issuer}/jwks`));

    const access = await jwtVerify(tokens.access_token, jwks, { issuer: stack.issuer, audience: API_AUDIENCE, typ: 'at+jwt' });
    expect(access.payload).toMatchObject({
      client_id: 'wallet-web',
      scope: 'wallet:read payments:write',
      roles: ['customer'],
      acr: 'urn:fintech:loa:1',
      amr: ['pwd'],
    });
    expect(access.payload.exp! - access.payload.iat!).toBe(600);

    const id = await jwtVerify(tokens.id_token, jwks, { issuer: stack.issuer, audience: 'wallet-web' });
    expect(id.payload.sub).toBe(access.payload.sub);
    expect(tokens.refresh_token).toBeTruthy();
  });

  it('requires PKCE from public clients', async () => {
    const params = new URLSearchParams({
      client_id: 'wallet-web',
      response_type: 'code',
      redirect_uri: stack.redirectUri,
      scope: 'openid',
      state: 'abc',
    });
    const res = await fetch(`${stack.issuer}/auth?${params}`, { redirect: 'manual' });
    const location = new URL(res.headers.get('location')!);
    expect(location.searchParams.get('error')).toBe('invalid_request');
    expect(location.searchParams.get('error_description')).toMatch(/PKCE/);
  });

  it('rejects a code exchanged with the wrong PKCE verifier', async () => {
    const browser = new Browser();
    const { uid, page } = await beginAuthorization(stack, browser);
    const loginUrl = `${stack.issuer}/interaction/${uid}/login`;
    const login = await browser.postForm(loginUrl, { email: 'admin@example.com', password: 'admin-demo-2027', csrf: csrfFrom(page.html) });
    let result = await browser.follow(login, loginUrl, stack.redirectUri);
    if (result.page?.url.endsWith('/passkey-offer')) {
      const skipUrl = `${stack.issuer}/interaction/${uid}/passkey/skip`;
      result = await browser.follow(await browser.postForm(skipUrl, { csrf: csrfFrom(result.page.html) }), skipUrl, stack.redirectUri);
    }
    await expect(exchangeCode(stack, result.callback!, 'a-verifier-an-attacker-guessed-0000000000000')).rejects.toThrow(/invalid_grant/);
  });

  it('gives the same answer for a wrong password and an unknown email', async () => {
    for (const [email, password] of [
      ['ana@example.com', 'definitely-wrong-password'],
      ['nobody@example.com', 'definitely-wrong-password'],
    ] as const) {
      const browser = new Browser();
      const { uid, page } = await beginAuthorization(stack, browser);
      const res = await browser.postForm(`${stack.issuer}/interaction/${uid}/login`, { email, password, csrf: csrfFrom(page.html) });
      expect(res.status).toBe(401);
      expect(await res.text()).toContain('Invalid email or password.');
    }
  });

  it('refuses form posts without the CSRF token', async () => {
    const browser = new Browser();
    const { uid } = await beginAuthorization(stack, browser);
    const res = await browser.postForm(`${stack.issuer}/interaction/${uid}/login`, { email: 'ana@example.com', password: 'wallet-demo-2027' });
    expect(res.status).toBe(403);
  });

  it('throttles password guessing after 5 failures', async () => {
    const browser = new Browser();
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) {
      const { uid, page } = await beginAuthorization(stack, browser);
      const res = await browser.postForm(`${stack.issuer}/interaction/${uid}/login`, {
        email: 'victim@example.com',
        password: `guess-number-${i}-000`,
        csrf: csrfFrom(page.html),
      });
      statuses.push(res.status);
    }
    expect(statuses).toEqual([401, 401, 401, 401, 401, 429]);
  });

  it('rotates refresh tokens and revokes the whole grant when an old one is reused', async () => {
    const { tokens } = await passwordLogin(stack, 'ana@example.com', 'wallet-demo-2027');
    const refresh = (token: string) => form({ grant_type: 'refresh_token', refresh_token: token, client_id: 'wallet-web' });

    const first = await refresh(tokens.refresh_token!);
    expect(first.status).toBe(200);
    const rotated = await json(first);
    expect(rotated.refresh_token).not.toBe(tokens.refresh_token);

    // An attacker replays the stolen, already-used refresh token...
    const replay = await refresh(tokens.refresh_token!);
    expect(replay.status).toBe(400);
    expect((await json(replay)).error).toBe('invalid_grant');

    // ...so the legitimate client's new refresh token is revoked too (token family revocation).
    const afterReuse = await refresh(rotated.refresh_token);
    expect(afterReuse.status).toBe(400);
  });

  it('issues machine tokens with client credentials, limited to the client scope', async () => {
    const basic = `Basic ${Buffer.from(`payments-worker:${WORKER_SECRET}`).toString('base64')}`;
    const res = await form({ grant_type: 'client_credentials', scope: 'settlements:write' }, { authorization: basic });
    expect(res.status).toBe(200);
    const claims = decodeJwt((await json(res)).access_token);
    expect(claims).toMatchObject({ sub: 'payments-worker', client_id: 'payments-worker', scope: 'settlements:write', aud: API_AUDIENCE });

    const greedy = await form({ grant_type: 'client_credentials', scope: 'payments:write' }, { authorization: basic });
    expect(greedy.status).toBe(400);

    const wrongSecret = await form(
      { grant_type: 'client_credentials', scope: 'settlements:write' },
      { authorization: `Basic ${Buffer.from('payments-worker:nope').toString('base64')}` },
    );
    expect(wrongSecret.status).toBe(401);
  });

  it('signs up a new user through the login interaction', async () => {
    const browser = new Browser();
    const { uid, verifier } = await beginAuthorization(stack, browser);
    const signupUrl = `${stack.issuer}/interaction/${uid}/signup`;
    const signupPage = await (await browser.get(signupUrl)).text();

    const weak = await browser.postForm(signupUrl, { name: 'Luis', email: 'luis@example.com', password: 'short', csrf: csrfFrom(signupPage) });
    expect(weak.status).toBe(400);

    const created = await browser.postForm(signupUrl, {
      name: 'Luis Pérez',
      email: 'Luis@Example.com',
      password: 'tacos al pastor every friday',
      csrf: csrfFrom(signupPage),
    });
    const offer = await browser.follow(created, signupUrl, stack.redirectUri);
    expect(offer.page?.url).toContain('/passkey-offer');

    const skipUrl = `${stack.issuer}/interaction/${uid}/passkey/skip`;
    const done = await browser.follow(await browser.postForm(skipUrl, { csrf: csrfFrom(offer.page!.html) }), skipUrl, stack.redirectUri);
    const tokens = await exchangeCode(stack, done.callback!, verifier);
    expect(decodeJwt(tokens.access_token).sub).toBe((await stack.users.findByEmail('luis@example.com'))!.id);
  });
});
