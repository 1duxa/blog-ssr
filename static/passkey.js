async function loginWithPasskey() {
  const options = await fetch("/webauthn/login/start")
    .then(r => r.json());

  options.publicKey.challenge =
    base64urlToArrayBuffer(options.publicKey.challenge);

  const credential = await navigator.credentials.get({
    publicKey: options.publicKey
  });

  const result = await fetch("/webauthn/login/finish", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(credential)
  });

  console.log(await result.text());
}
function base64urlToArrayBuffer(base64url) {
  const padding = '='.repeat((4 - base64url.length % 4) % 4);
  const base64 = (base64url + padding)
    .replace(/-/g, '+')
    .replace(/_/g, '/');

  const raw = atob(base64);
  const buffer = new ArrayBuffer(raw.length);
  const view = new Uint8Array(buffer);

  for (let i = 0; i < raw.length; i++) {
    view[i] = raw.charCodeAt(i);
  }

  return buffer;
}
