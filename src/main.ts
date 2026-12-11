import { buildAuthServer } from './auth-server/app.js';
import { loadConfig } from './config.js';
import { loadSigningKeys } from './keys.js';
import { InMemoryUserStore, seedDemoUsers, DEMO_USERS } from './users/user-store.js';
import { buildWalletApi } from './wallet-api/app.js';

// Load .env when present (Node 22+ built-in, no dotenv dependency).
try {
  process.loadEnvFile();
} catch {
  // no .env file: rely on the real environment
}

const config = loadConfig();
const users = new InMemoryUserStore();
if (config.seedDemoUsers) await seedDemoUsers(users);

const auth = buildAuthServer({
  issuer: config.issuer,
  users,
  jwks: await loadSigningKeys(),
  cookieKeys: config.cookieKeys,
  csrfSecret: config.csrfSecret,
  apiAudience: config.apiAudience,
  walletWebRedirectUris: [`${config.walletApiUrl}/demo/callback.html`],
  paymentsWorkerSecret: config.paymentsWorkerSecret,
  trustProxy: process.env.TRUST_PROXY === 'true',
});

const wallet = buildWalletApi({ issuer: config.issuer, audience: config.apiAudience, stepUpThreshold: config.stepUpThreshold });

const authPort = Number(new URL(config.issuer).port || 4000);
const walletPort = Number(new URL(config.walletApiUrl).port || 4001);

const authServer = auth.app.listen(authPort, () => console.log(`Auth server (OIDC issuer) on ${config.issuer}`));
const walletServer = wallet.listen(walletPort, () => {
  console.log(`Wallet API on ${config.walletApiUrl}`);
  console.log(`Demo app:  ${config.walletApiUrl}/demo/`);
  if (config.seedDemoUsers) console.log(`Demo users: ${DEMO_USERS.map((u) => `${u.email} / ${u.password}`).join(', ')}`);
});

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => {
    authServer.close();
    walletServer.close();
    process.exit(0);
  });
}
