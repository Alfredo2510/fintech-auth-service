import { randomBytes, scrypt, timingSafeEqual, type ScryptOptions } from 'node:crypto';

/**
 * Password hashing with scrypt (memory-hard, built into Node, no native addon needed).
 * Parameters are stored with each hash so they can be raised later without breaking old hashes.
 * Format: scrypt$N$r$p$<salt base64url>$<hash base64url>
 */
const N = 2 ** 15;
const R = 8;
const P = 1;
const KEY_LENGTH = 32;

function derive(password: string, salt: Buffer, options: ScryptOptions): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password.normalize('NFKC'), salt, KEY_LENGTH, { ...options, maxmem: 128 * options.N! * options.r! * 2 }, (err, key) =>
      err ? reject(err) : resolve(key),
    );
  });
}

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  const key = await derive(password, salt, { N, r: R, p: P });
  return ['scrypt', N, R, P, salt.toString('base64url'), key.toString('base64url')].join('$');
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const [scheme, n, r, p, salt, hash] = stored.split('$');
  if (scheme !== 'scrypt' || !n || !r || !p || !salt || !hash) return false;
  const expected = Buffer.from(hash, 'base64url');
  const actual = await derive(password, Buffer.from(salt, 'base64url'), { N: Number(n), r: Number(r), p: Number(p) });
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

/**
 * Used when the email does not exist, so a failed login takes the same time either way
 * and attackers cannot discover which emails are registered by timing the response.
 */
let dummyHash: Promise<string> | undefined;
export function getDummyHash(): Promise<string> {
  dummyHash ??= hashPassword(randomBytes(16).toString('hex'));
  return dummyHash;
}

const COMMON_PASSWORDS = new Set([
  'password1234', '123456789012', 'qwertyuiopas', 'contraseña123', 'contrasena123', 'iloveyou1234',
  'passwordpassword', 'administrator', 'welcome12345', 'letmein12345', 'mexico123456', '1q2w3e4r5t6y',
]);

/** NIST SP 800-63B style: long passphrases, block known-bad ones, no forced symbol rules. */
export function passwordPolicyError(password: string, email: string): string | null {
  if (password.length < 12) return 'Use at least 12 characters (a short sentence works great).';
  if (password.length > 128) return 'Use at most 128 characters.';
  if (COMMON_PASSWORDS.has(password.toLowerCase())) return 'That password is too common. Choose another one.';
  const local = email.split('@')[0]?.toLowerCase();
  if (local && local.length >= 4 && password.toLowerCase().includes(local)) return 'Do not include your email in the password.';
  return null;
}
