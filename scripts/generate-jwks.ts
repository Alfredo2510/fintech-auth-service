// Prints a new private signing key set for the SIGNING_JWKS environment variable.
// To rotate, append the current keys AFTER the new one: oidc-provider signs with the first key
// and keeps publishing the old public keys so tokens already issued stay valid until they expire.
import { generateSigningKey } from '../src/keys.js';

const current = process.env.SIGNING_JWKS ? (JSON.parse(process.env.SIGNING_JWKS) as { keys: object[] }).keys : [];
console.log(JSON.stringify({ keys: [await generateSigningKey(), ...current] }));
