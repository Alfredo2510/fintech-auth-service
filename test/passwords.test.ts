import { describe, expect, it } from 'vitest';
import { LoginThrottle } from '../src/users/login-throttle.js';
import { hashPassword, passwordPolicyError, verifyPassword } from '../src/users/passwords.js';

describe('password hashing', () => {
  it('hashes with scrypt, a random salt and embedded parameters', async () => {
    const a = await hashPassword('correct horse battery staple');
    const b = await hashPassword('correct horse battery staple');
    expect(a).toMatch(/^scrypt\$32768\$8\$1\$/);
    expect(a).not.toBe(b); // different salts
    expect(await verifyPassword('correct horse battery staple', a)).toBe(true);
    expect(await verifyPassword('correct horse battery stapler', a)).toBe(false);
  });

  it('rejects malformed stored hashes instead of throwing', async () => {
    expect(await verifyPassword('anything', 'md5$abc')).toBe(false);
  });

  it('applies a length-first policy and blocks common passwords', () => {
    expect(passwordPolicyError('short', 'ana@example.com')).toMatch(/12 characters/);
    expect(passwordPolicyError('password1234', 'ana@example.com')).toMatch(/too common/);
    expect(passwordPolicyError('roberto-is-great-2027', 'roberto@example.com')).toMatch(/email/);
    expect(passwordPolicyError('my cat sleeps on the keyboard', 'ana@example.com')).toBeNull();
  });
});

describe('login throttle', () => {
  it('blocks after 5 failures for the same email + IP and resets after the window', () => {
    let now = 0;
    const throttle = new LoginThrottle(5, 60_000, () => now);
    for (let i = 0; i < 5; i++) throttle.recordFailure('ana@example.com', '1.1.1.1');
    expect(throttle.retryAfter('ana@example.com', '1.1.1.1')).toBe(60);
    expect(throttle.retryAfter('ana@example.com', '2.2.2.2')).toBe(0); // other networks are not locked out
    now = 61_000;
    expect(throttle.retryAfter('ana@example.com', '1.1.1.1')).toBe(0);
  });
});
