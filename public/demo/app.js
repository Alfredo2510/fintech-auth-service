// Minimal OAuth 2.0 Authorization Code + PKCE client, no libraries, to show every step.
// Tokens live in sessionStorage to keep the demo simple. In production a browser app should use a
// backend-for-frontend (BFF) with an httpOnly cookie, or keep tokens only in memory.

const config = await (await fetch('./config.json')).json();
const discovery = await (await fetch(`${config.issuer}/.well-known/openid-configuration`)).json();
const redirectUri = new URL('./callback.html', window.location.href).href;
const $ = (id) => document.getElementById(id);
const store = sessionStorage;

const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const randomString = () => b64url(crypto.getRandomValues(new Uint8Array(32)));
const sha256 = async (text) => b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
const decodeJwt = (jwt) => JSON.parse(atob(jwt.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
const show = (value) => ($('output').textContent = typeof value === 'string' ? value : JSON.stringify(value, null, 2));

async function login({ passkey = false } = {}) {
  const verifier = randomString();
  const state = randomString();
  store.setItem('pkce', JSON.stringify({ verifier, state }));
  const params = new URLSearchParams({
    client_id: config.clientId,
    response_type: 'code',
    redirect_uri: redirectUri,
    scope: 'openid email profile offline_access wallet:read payments:write',
    // offline_access (refresh tokens) requires prompt=consent; first-party apps are auto-approved.
    prompt: passkey ? 'login consent' : 'consent',
    state,
    code_challenge: await sha256(verifier),
    code_challenge_method: 'S256',
  });
  if (passkey) params.set('acr_values', config.passkeyAcr);
  window.location.assign(`${discovery.authorization_endpoint}?${params}`);
}

async function tokenRequest(body) {
  const res = await fetch(discovery.token_endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: config.clientId, ...body }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(`${data.error}: ${data.error_description}`);
  store.setItem('tokens', JSON.stringify(data));
  return data;
}

async function handleCallback() {
  const params = new URLSearchParams(window.location.search);
  if (!params.has('code') && !params.has('error')) return;
  const pkce = JSON.parse(store.getItem('pkce') ?? '{}');
  store.removeItem('pkce');
  window.history.replaceState({}, '', './');
  if (params.get('error')) return show(`${params.get('error')}: ${params.get('error_description')}`);
  if (params.get('state') !== pkce.state) return show('State mismatch: possible CSRF, ignoring the response.');
  await tokenRequest({ grant_type: 'authorization_code', code: params.get('code'), redirect_uri: redirectUri, code_verifier: pkce.verifier });
}

async function callApi(path, init = {}) {
  const tokens = JSON.parse(store.getItem('tokens') ?? '{}');
  const res = await fetch(path, {
    ...init,
    headers: { authorization: `Bearer ${tokens.access_token}`, 'content-type': 'application/json', ...(init.headers ?? {}) },
  });
  const challenge = res.headers.get('www-authenticate');
  $('step-up').hidden = !challenge?.includes('insufficient_user_authentication');
  show({ status: res.status, 'www-authenticate': challenge ?? undefined, body: await res.json() });
}

function render() {
  const tokens = JSON.parse(store.getItem('tokens') ?? 'null');
  $('signed-out').hidden = !!tokens;
  $('signed-in').hidden = !tokens;
  if (tokens) $('claims').textContent = JSON.stringify(decodeJwt(tokens.access_token), null, 2);
}

const calls = {
  me: () => callApi('/wallets/me'),
  small: () => callApi('/payments', { method: 'POST', body: JSON.stringify({ amount: '50000', to: 'shop_123' }) }),
  large: () => callApi('/payments', { method: 'POST', body: JSON.stringify({ amount: '1500000', to: 'landlord_456' }) }),
  admin: () => callApi('/admin/stats'),
};

$('login').addEventListener('click', () => login());
$('step-up').addEventListener('click', () => login({ passkey: true }));
document.querySelectorAll('[data-call]').forEach((button) => button.addEventListener('click', () => calls[button.dataset.call]()));
$('refresh').addEventListener('click', async () => {
  const tokens = JSON.parse(store.getItem('tokens') ?? '{}');
  try {
    await tokenRequest({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token });
    show('Refreshed. The old refresh token is now invalid (rotation).');
  } catch (error) {
    show(error.message);
  }
  render();
});
$('logout').addEventListener('click', () => {
  const tokens = JSON.parse(store.getItem('tokens') ?? '{}');
  store.removeItem('tokens');
  const params = new URLSearchParams({ id_token_hint: tokens.id_token, post_logout_redirect_uri: new URL('./', window.location.href).href });
  window.location.assign(`${discovery.end_session_endpoint}?${params}`);
});

try {
  await handleCallback();
} catch (error) {
  show(error.message);
}
render();
