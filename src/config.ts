import { randomBytes } from 'node:crypto';

/** Authentication context class references: how strongly the user proved who they are. */
export const ACR = {
  /** Something you know: email + password. */
  PASSWORD: 'urn:fintech:loa:1',
  /** Phishing-resistant: a passkey (WebAuthn) with user verification. */
  PASSKEY: 'urn:fintech:loa:2',
} as const;

export const SCOPES = {
  WALLET_READ: 'wallet:read',
  PAYMENTS_WRITE: 'payments:write',
  SETTLEMENTS_WRITE: 'settlements:write',
} as const;

export const CLIENTS = {
  WALLET_WEB: 'wallet-web',
  PAYMENTS_WORKER: 'payments-worker',
} as const;

export interface AppConfig {
  issuer: string;
  walletApiUrl: string;
  /** Resource indicator (RFC 8707) and `aud` of access tokens for the wallet API. */
  apiAudience: string;
  cookieKeys: string[];
  csrfSecret: string;
  paymentsWorkerSecret: string;
  /** Payments above this amount (minor units) need a passkey login. 1000000 = 10,000.00 MXN. */
  stepUpThreshold: bigint;
  seedDemoUsers: boolean;
}

const devSecret = () => randomBytes(32).toString('base64url');

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const production = env.NODE_ENV === 'production';
  const required = (name: string): string => {
    const value = env[name];
    if (value) return value;
    if (production) throw new Error(`Missing required environment variable ${name}`);
    return devSecret();
  };
  return {
    issuer: env.ISSUER || 'http://localhost:4000',
    walletApiUrl: env.WALLET_API_URL || 'http://localhost:4001',
    apiAudience: env.API_AUDIENCE || 'https://api.wallet.local',
    cookieKeys: required('COOKIE_KEYS').split(','),
    csrfSecret: required('CSRF_SECRET'),
    paymentsWorkerSecret: production ? required('PAYMENTS_WORKER_SECRET') : env.PAYMENTS_WORKER_SECRET || 'dev-worker-secret-change-me',
    stepUpThreshold: BigInt(env.STEP_UP_THRESHOLD || '1000000'),
    seedDemoUsers: env.SEED_DEMO_USERS ? env.SEED_DEMO_USERS === 'true' : !production,
  };
}
