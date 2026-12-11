import { exportJWK, generateKeyPair, type JWK } from 'jose';

/**
 * Signing keys for ID tokens and JWT access tokens.
 *
 * In production, pass a private JWKS through the SIGNING_JWKS env var (or a secrets manager).
 * oidc-provider signs with the FIRST key of each algorithm and publishes all public keys at /jwks,
 * which is what makes zero-downtime rotation possible:
 *   1. add the new key at the END of the set and deploy (resource servers learn it from /jwks)
 *   2. move it to the FRONT and deploy (new tokens are signed with it)
 *   3. remove the old key once every token signed with it has expired
 */
export async function generateSigningKey(): Promise<JWK> {
  const { privateKey } = await generateKeyPair('ES256', { extractable: true });
  const jwk = await exportJWK(privateKey);
  return { ...jwk, alg: 'ES256', use: 'sig', kid: `es256-${new Date().toISOString().slice(0, 10)}-${crypto.randomUUID().slice(0, 8)}` };
}

export async function loadSigningKeys(env: NodeJS.ProcessEnv = process.env): Promise<{ keys: JWK[] }> {
  if (env.SIGNING_JWKS) {
    const jwks = JSON.parse(env.SIGNING_JWKS) as { keys: JWK[] };
    if (!Array.isArray(jwks.keys) || jwks.keys.length === 0) throw new Error('SIGNING_JWKS must contain at least one key');
    return jwks;
  }
  if (env.NODE_ENV === 'production') throw new Error('SIGNING_JWKS is required in production');
  // Development: an ephemeral key. Tokens become invalid on restart, which is fine locally.
  return { keys: [await generateSigningKey()] };
}
