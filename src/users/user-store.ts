import { randomBytes } from 'node:crypto';
import { hashPassword } from './passwords.js';

export interface Passkey {
  /** Credential id, base64url. */
  id: string;
  publicKey: Uint8Array<ArrayBuffer>;
  /** Signature counter; a counter that goes backwards can indicate a cloned authenticator. */
  counter: number;
  transports: string[];
  deviceType: 'singleDevice' | 'multiDevice';
  backedUp: boolean;
  createdAt: Date;
}

export interface User {
  id: string;
  email: string;
  name: string;
  passwordHash: string;
  roles: string[];
  /** Random WebAuthn user handle (base64url). Never the email or the internal id, to avoid leaking PII to authenticators. */
  webauthnUserId: string;
  passkeys: Passkey[];
  createdAt: Date;
}

export interface UserStore {
  findById(id: string): Promise<User | undefined>;
  findByEmail(email: string): Promise<User | undefined>;
  findByPasskeyId(credentialId: string): Promise<User | undefined>;
  create(input: { email: string; name: string; password: string; roles?: string[] }): Promise<User>;
  addPasskey(userId: string, passkey: Passkey): Promise<void>;
  updatePasskeyCounter(userId: string, credentialId: string, counter: number): Promise<void>;
  count(): Promise<number>;
}

export class EmailTakenError extends Error {}

export const normalizeEmail = (email: string) => email.trim().toLowerCase();

/** In-memory adapter. Swap for a SQL table (users) + (passkeys) with a unique index on email and credential id. */
export class InMemoryUserStore implements UserStore {
  private readonly users = new Map<string, User>();

  async findById(id: string) {
    return this.users.get(id);
  }

  async findByEmail(email: string) {
    const normalized = normalizeEmail(email);
    return [...this.users.values()].find((u) => u.email === normalized);
  }

  async findByPasskeyId(credentialId: string) {
    return [...this.users.values()].find((u) => u.passkeys.some((p) => p.id === credentialId));
  }

  async create(input: { email: string; name: string; password: string; roles?: string[] }) {
    const email = normalizeEmail(input.email);
    if (await this.findByEmail(email)) throw new EmailTakenError(email);
    const user: User = {
      id: `usr_${randomBytes(12).toString('hex')}`,
      email,
      name: input.name.trim(),
      passwordHash: await hashPassword(input.password),
      roles: input.roles ?? ['customer'],
      webauthnUserId: randomBytes(32).toString('base64url'),
      passkeys: [],
      createdAt: new Date(),
    };
    this.users.set(user.id, user);
    return user;
  }

  async addPasskey(userId: string, passkey: Passkey) {
    this.users.get(userId)?.passkeys.push(passkey);
  }

  async updatePasskeyCounter(userId: string, credentialId: string, counter: number) {
    const passkey = this.users.get(userId)?.passkeys.find((p) => p.id === credentialId);
    if (passkey) passkey.counter = counter;
  }

  async count() {
    return this.users.size;
  }
}

export const DEMO_USERS = [
  { email: 'ana@example.com', name: 'Ana López', password: 'wallet-demo-2027', roles: ['customer'] },
  { email: 'admin@example.com', name: 'Operations Admin', password: 'admin-demo-2027', roles: ['admin'] },
] as const;

export async function seedDemoUsers(store: UserStore): Promise<void> {
  for (const user of DEMO_USERS) {
    if (!(await store.findByEmail(user.email))) await store.create({ ...user, roles: [...user.roles] });
  }
}
