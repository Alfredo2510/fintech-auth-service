// Server-rendered pages for the login interaction. No inline scripts, so the CSP can be strict.

const escape = (value: string) =>
  value.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

function layout(title: string, body: string, data: Record<string, string> = {}, scripts: string[] = []) {
  const attrs = Object.entries(data)
    .map(([k, v]) => ` data-${k}="${escape(v)}"`)
    .join('');
  const tags = scripts.map((src) => `<script src="${src}" defer></script>`).join('\n    ');
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${escape(title)} · Fintech Wallet</title>
    <link rel="stylesheet" href="/static/styles.css" />
    ${tags}
  </head>
  <body${attrs}>
    <main class="card">
      <p class="brand">Fintech Wallet</p>
      ${body}
    </main>
  </body>
</html>`;
}

const errorBox = (message?: string) => (message ? `<p class="error" role="alert">${escape(message)}</p>` : '');

export interface LoginView {
  uid: string;
  csrf: string;
  clientName: string;
  requirePasskey: boolean;
  email?: string;
  error?: string;
}

export function loginPage(v: LoginView): string {
  const passwordForm = v.requirePasskey
    ? `<p class="notice">This action needs a stronger sign-in. Use your passkey to continue.</p>`
    : `<form method="post" action="/interaction/${escape(v.uid)}/login" class="stack">
        <input type="hidden" name="csrf" value="${escape(v.csrf)}" />
        <label>Email <input name="email" type="email" autocomplete="username webauthn" required value="${escape(v.email ?? '')}" /></label>
        <label>Password <input name="password" type="password" autocomplete="current-password" required /></label>
        <button type="submit">Sign in with password</button>
      </form>
      <p class="divider"><span>or</span></p>`;
  return layout(
    'Sign in',
    `<h1>Sign in</h1>
      <p class="muted">to continue to <strong>${escape(v.clientName)}</strong></p>
      ${errorBox(v.error)}
      ${passwordForm}
      <button type="button" id="passkey-login" class="secondary">🔑 Sign in with a passkey</button>
      <p id="passkey-status" class="muted" aria-live="polite"></p>
      ${v.requirePasskey ? '' : `<p class="muted small">New here? <a href="/interaction/${escape(v.uid)}/signup">Create an account</a></p>`}
      <p class="muted small"><a href="/interaction/${escape(v.uid)}/abort">Cancel</a></p>`,
    { uid: v.uid, csrf: v.csrf },
    ['/static/vendor/simplewebauthn-browser.js', '/static/login.js'],
  );
}

export interface SignupView {
  uid: string;
  csrf: string;
  email?: string;
  name?: string;
  error?: string;
}

export function signupPage(v: SignupView): string {
  return layout(
    'Create account',
    `<h1>Create your account</h1>
      ${errorBox(v.error)}
      <form method="post" action="/interaction/${escape(v.uid)}/signup" class="stack">
        <input type="hidden" name="csrf" value="${escape(v.csrf)}" />
        <label>Full name <input name="name" autocomplete="name" required maxlength="100" value="${escape(v.name ?? '')}" /></label>
        <label>Email <input name="email" type="email" autocomplete="username" required value="${escape(v.email ?? '')}" /></label>
        <label>Password <input name="password" type="password" autocomplete="new-password" required minlength="12" /></label>
        <p class="muted small">At least 12 characters. A short sentence is easier to remember and harder to guess.</p>
        <button type="submit">Create account</button>
      </form>
      <p class="muted small"><a href="/interaction/${escape(v.uid)}">Back to sign in</a></p>`,
  );
}

export function passkeyOfferPage(v: { uid: string; csrf: string; name: string }): string {
  return layout(
    'Add a passkey',
    `<h1>Add a passkey?</h1>
      <p>Hi ${escape(v.name)}. Passkeys let you sign in with your fingerprint, face or screen lock.
      They cannot be phished or reused, and they are required for large payments.</p>
      <button type="button" id="passkey-register">🔑 Create a passkey</button>
      <p id="passkey-status" class="muted" aria-live="polite"></p>
      <form method="post" action="/interaction/${escape(v.uid)}/passkey/skip">
        <input type="hidden" name="csrf" value="${escape(v.csrf)}" />
        <button type="submit" class="link">Not now</button>
      </form>`,
    { uid: v.uid, csrf: v.csrf },
    ['/static/vendor/simplewebauthn-browser.js', '/static/passkey-offer.js'],
  );
}

export function errorPage(title: string, message: string): string {
  return layout(title, `<h1>${escape(title)}</h1><p>${escape(message)}</p>`);
}
