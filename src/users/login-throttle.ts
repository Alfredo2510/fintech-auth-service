/**
 * Slows down password guessing: after `maxFailures` failed logins for the same
 * email + IP inside `windowMs`, further attempts are refused until the window ends.
 * Keyed by email AND ip so an attacker cannot lock a victim out from another network.
 * In production this state belongs in Redis so every instance shares it.
 */
export class LoginThrottle {
  private readonly failures = new Map<string, { count: number; firstAt: number }>();

  constructor(
    private readonly maxFailures = 5,
    private readonly windowMs = 15 * 60 * 1000,
    private readonly now: () => number = Date.now,
  ) {}

  private key(email: string, ip: string) {
    return `${email.toLowerCase()}|${ip}`;
  }

  /** Seconds until the caller may try again, or 0 if not blocked. */
  retryAfter(email: string, ip: string): number {
    const entry = this.failures.get(this.key(email, ip));
    if (!entry) return 0;
    const elapsed = this.now() - entry.firstAt;
    if (elapsed > this.windowMs) {
      this.failures.delete(this.key(email, ip));
      return 0;
    }
    return entry.count >= this.maxFailures ? Math.ceil((this.windowMs - elapsed) / 1000) : 0;
  }

  recordFailure(email: string, ip: string): void {
    const key = this.key(email, ip);
    const entry = this.failures.get(key);
    if (!entry || this.now() - entry.firstAt > this.windowMs) this.failures.set(key, { count: 1, firstAt: this.now() });
    else entry.count += 1;
  }

  reset(email: string, ip: string): void {
    this.failures.delete(this.key(email, ip));
  }
}
