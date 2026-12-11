import { createHmac, timingSafeEqual } from 'node:crypto';

/**
 * CSRF tokens bound to the interaction uid. The interaction cookie is already SameSite=Lax,
 * so this is defence in depth: a forged form also needs a token only our page can know.
 */
export function createCsrf(secret: string) {
  const sign = (uid: string) => createHmac('sha256', secret).update(`csrf:${uid}`).digest('base64url');
  return {
    token: sign,
    verify(uid: string, token: unknown): boolean {
      if (typeof token !== 'string') return false;
      const expected = Buffer.from(sign(uid));
      const actual = Buffer.from(token);
      return actual.length === expected.length && timingSafeEqual(actual, expected);
    },
  };
}
