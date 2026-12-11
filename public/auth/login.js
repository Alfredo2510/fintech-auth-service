// Passkey sign-in on the login page. SimpleWebAuthnBrowser is loaded as a UMD global.
const { startAuthentication, browserSupportsWebAuthn } = window.SimpleWebAuthnBrowser;
const { uid, csrf } = document.body.dataset;
const button = document.getElementById('passkey-login');
const status = document.getElementById('passkey-status');

async function postJSON(url, body) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json', 'x-csrf-token': csrf },
    body: JSON.stringify(body ?? {}),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error ?? 'Request failed');
  return data;
}

if (!browserSupportsWebAuthn()) {
  button.disabled = true;
  status.textContent = 'This browser does not support passkeys.';
}

button.addEventListener('click', async () => {
  button.disabled = true;
  status.textContent = 'Waiting for your passkey…';
  try {
    const optionsJSON = await postJSON(`/interaction/${uid}/passkey/authentication-options`);
    const response = await startAuthentication({ optionsJSON });
    const { redirectTo } = await postJSON(`/interaction/${uid}/passkey/authentication`, response);
    window.location.assign(redirectTo);
  } catch (error) {
    status.textContent = error.name === 'NotAllowedError' ? 'Passkey sign-in was cancelled.' : error.message;
    button.disabled = false;
  }
});
