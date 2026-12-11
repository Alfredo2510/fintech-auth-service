// Passkey registration right after a password login ("upgrade to a passkey" pattern).
const { startRegistration, browserSupportsWebAuthn } = window.SimpleWebAuthnBrowser;
const { uid, csrf } = document.body.dataset;
const button = document.getElementById('passkey-register');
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
  status.textContent = 'This browser does not support passkeys. You can continue without one.';
}

button.addEventListener('click', async () => {
  button.disabled = true;
  status.textContent = 'Follow the prompt from your device…';
  try {
    const optionsJSON = await postJSON(`/interaction/${uid}/passkey/registration-options`);
    const response = await startRegistration({ optionsJSON });
    const { redirectTo } = await postJSON(`/interaction/${uid}/passkey/registration`, response);
    status.textContent = 'Passkey saved!';
    window.location.assign(redirectTo);
  } catch (error) {
    status.textContent = error.name === 'NotAllowedError' ? 'Cancelled. You can try again or skip.' : error.message;
    button.disabled = false;
  }
});
