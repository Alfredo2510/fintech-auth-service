import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Browser, csrfFrom } from './helpers/browser.js';
import { beginAuthorization, decodeJwt, exchangeCode, startStack, type Stack, type Tokens } from './helpers/stack.js';
import { json } from './helpers/browser.js';
import { VirtualAuthenticator } from './helpers/virtual-authenticator.js';

describe('Passkeys (WebAuthn)', () => {
  let stack: Stack;
  let authenticator: VirtualAuthenticator;
  const browser = new Browser();

  beforeAll(async () => {
    stack = await startStack();
    authenticator = new VirtualAuthenticator(stack.issuer);
  });
  afterAll(async () => {
    await stack.close();
  });

  /** Runs a passkey sign-in on a fresh authorization request that asks for the passkey ACR. */
  async function passkeyLogin(device = authenticator): Promise<Tokens> {
    const { uid, page, verifier } = await beginAuthorization(stack, browser, { prompt: 'login consent', acr_values: 'urn:fintech:loa:2' });
    const csrf = { 'x-csrf-token': csrfFrom(page.html) };
    const options = await json(browser.postJson(`${stack.issuer}/interaction/${uid}/passkey/authentication-options`, {}, csrf));
    const verify = await browser.postJson(`${stack.issuer}/interaction/${uid}/passkey/authentication`, device.get(options), csrf);
    expect(verify.status).toBe(200);
    const { redirectTo } = await json(verify);
    const result = await browser.follow(await browser.get(redirectTo), redirectTo, stack.redirectUri);
    return exchangeCode(stack, result.callback!, verifier);
  }

  it('offers a passkey after a password login and registers it', async () => {
    const { uid, page, verifier } = await beginAuthorization(stack, browser);
    const loginUrl = `${stack.issuer}/interaction/${uid}/login`;
    const offer = await browser.follow(
      await browser.postForm(loginUrl, { email: 'ana@example.com', password: 'wallet-demo-2027', csrf: csrfFrom(page.html) }),
      loginUrl,
      stack.redirectUri,
    );
    expect(offer.page?.url).toContain('/passkey-offer');

    const csrf = { 'x-csrf-token': csrfFrom(offer.page!.html) };
    const options = await json(browser.postJson(`${stack.issuer}/interaction/${uid}/passkey/registration-options`, {}, csrf));
    expect(options.authenticatorSelection).toMatchObject({ residentKey: 'required', userVerification: 'required' });
    expect(options.user.name).toBe('ana@example.com');
    expect(options.user.id).not.toContain('ana'); // the user handle carries no personal data

    const registered = await browser.postJson(`${stack.issuer}/interaction/${uid}/passkey/registration`, authenticator.create(options), csrf);
    expect(registered.status).toBe(200);
    const { redirectTo } = await json(registered);
    const result = await browser.follow(await browser.get(redirectTo), redirectTo, stack.redirectUri);
    const tokens = await exchangeCode(stack, result.callback!, verifier);

    expect(decodeJwt(tokens.access_token).acr).toBe('urn:fintech:loa:1'); // this login itself was a password
    const ana = await stack.users.findByEmail('ana@example.com');
    expect(ana!.passkeys).toHaveLength(1);
    expect(ana!.passkeys[0]).toMatchObject({ deviceType: 'multiDevice', backedUp: true });
  });

  it('signs in with the passkey at the stronger assurance level and unlocks large payments', async () => {
    const tokens = await passkeyLogin();
    const claims = decodeJwt(tokens.access_token);
    expect(claims).toMatchObject({ acr: 'urn:fintech:loa:2', amr: ['hwk', 'user'] });

    const payment = await fetch(`${stack.walletUrl}/payments`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${tokens.access_token}` },
      body: JSON.stringify({ amount: '1500000', to: 'landlord' }),
    });
    expect(payment.status).toBe(201);
    expect(await json(payment)).toMatchObject({ authorized_with: 'urn:fintech:loa:2' });

    const ana = await stack.users.findByEmail('ana@example.com');
    expect(ana!.passkeys[0]!.counter).toBeGreaterThan(0);
  });

  it('does not accept a password when the app asked for a passkey', async () => {
    const { uid, page } = await beginAuthorization(stack, browser, { prompt: 'login consent', acr_values: 'urn:fintech:loa:2' });
    expect(page.html).toContain('needs a stronger sign-in');
    expect(page.html).not.toContain('name="password"');
    const res = await browser.postForm(`${stack.issuer}/interaction/${uid}/login`, {
      email: 'ana@example.com',
      password: 'wallet-demo-2027',
      csrf: csrfFrom(page.html),
    });
    expect(res.status).toBe(400);
  });

  it('rejects an assertion made for another origin (phishing site)', async () => {
    const { uid, page } = await beginAuthorization(stack, browser, { prompt: 'login consent', acr_values: 'urn:fintech:loa:2' });
    const csrf = { 'x-csrf-token': csrfFrom(page.html) };
    const options = await json(browser.postJson(`${stack.issuer}/interaction/${uid}/passkey/authentication-options`, {}, csrf));
    const phished = authenticator.get(options, { origin: 'https://wallet-login.example.net' });
    const res = await browser.postJson(`${stack.issuer}/interaction/${uid}/passkey/authentication`, phished, csrf);
    expect(res.status).toBe(400);
  });

  it('uses each challenge only once', async () => {
    const { uid, page } = await beginAuthorization(stack, browser, { prompt: 'login consent', acr_values: 'urn:fintech:loa:2' });
    const csrf = { 'x-csrf-token': csrfFrom(page.html) };
    const options = await json(browser.postJson(`${stack.issuer}/interaction/${uid}/passkey/authentication-options`, {}, csrf));
    const assertion = authenticator.get(options);
    const first = await browser.postJson(`${stack.issuer}/interaction/${uid}/passkey/authentication`, assertion, csrf);
    expect(first.status).toBe(200);
    const replay = await browser.postJson(`${stack.issuer}/interaction/${uid}/passkey/authentication`, assertion, csrf);
    expect(replay.status).toBe(400);
  });

  it('rejects passkeys it has never seen', async () => {
    const stranger = new VirtualAuthenticator(stack.issuer);
    stranger.create({
      challenge: 'x',
      rp: { id: 'localhost', name: 'x' },
      user: { id: 'dW5rbm93bg', name: 'x', displayName: 'x' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
    });
    await expect(passkeyLogin(stranger)).rejects.toThrow();
  });
});
