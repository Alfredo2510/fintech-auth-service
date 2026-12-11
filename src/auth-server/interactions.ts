import express, { type NextFunction, type Request, type Response } from 'express';
import helmet from 'helmet';
import type Provider from 'oidc-provider';
import { ACR, CLIENTS } from '../config.js';
import type { LoginThrottle } from '../users/login-throttle.js';
import { getDummyHash, passwordPolicyError, verifyPassword } from '../users/passwords.js';
import { EmailTakenError, normalizeEmail, type UserStore } from '../users/user-store.js';
import type { createCsrf } from './csrf.js';
import { PasskeyError, type PasskeyService } from './passkeys.js';
import { errorPage, loginPage, passkeyOfferPage, signupPage } from './views.js';

const FIRST_PARTY_CLIENTS = new Set<string>([CLIENTS.WALLET_WEB]);

type LoginResult = {
  accountId: string;
  acr: string;
  amr: string[];
  [claim: string]: unknown;
};

export interface InteractionDeps {
  provider: Provider;
  users: UserStore;
  passkeys: PasskeyService;
  throttle: LoginThrottle;
  csrf: ReturnType<typeof createCsrf>;
  /** Origins allowed as final redirect targets after a form post (CSP form-action). */
  clientOrigins: string[];
}

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/**
 * Custom login UI for oidc-provider. Each step first calls interactionDetails(),
 * which only succeeds with the signed interaction cookie of this browser.
 */
export function interactionRouter(deps: InteractionDeps) {
  const { provider, users, passkeys, throttle, csrf } = deps;
  const router = express.Router();
  /** Password checked, waiting for the user to add a passkey or skip. Keyed by interaction uid. */
  const pendingLogins = new Map<string, LoginResult>();

  router.use(
    '/interaction',
    helmet({
      contentSecurityPolicy: {
        directives: {
          // After the login form posts, the browser follows redirects back to the client app.
          'form-action': ["'self'", ...deps.clientOrigins],
        },
      },
    }),
    express.urlencoded({ extended: false, limit: '10kb' }),
    express.json({ limit: '50kb' }),
    (_req, res, next) => {
      res.set('cache-control', 'no-store');
      next();
    },
  );

  const handler =
    (fn: (req: Request, res: Response) => Promise<unknown>) => (req: Request, res: Response, next: NextFunction) =>
      fn(req, res).catch(next);

  async function details(req: Request, res: Response) {
    const interaction = await provider.interactionDetails(req, res);
    if (interaction.uid !== req.params.uid) throw new HttpError(400, 'This sign-in link does not match your session.');
    return interaction;
  }

  function requireCsrf(uid: string, token: unknown) {
    if (!csrf.verify(uid, token)) throw new HttpError(403, 'Your form expired. Go back and try again.');
  }

  const wantsPasskey = (params: Record<string, unknown>) =>
    String(params.acr_values ?? '')
      .split(' ')
      .includes(ACR.PASSKEY);

  async function renderLogin(req: Request, res: Response, extra: { email?: string; error?: string; status?: number } = {}) {
    const interaction = await details(req, res);
    const client = await provider.Client.find(String(interaction.params.client_id));
    res.status(extra.status ?? 200).type('html').send(
      loginPage({
        uid: interaction.uid,
        csrf: csrf.token(interaction.uid),
        clientName: client?.clientName ?? 'the app',
        requirePasskey: wantsPasskey(interaction.params),
        ...(extra.email !== undefined && { email: extra.email }),
        ...(extra.error !== undefined && { error: extra.error }),
      }),
    );
  }

  async function finishLogin(req: Request, res: Response, uid: string, login: LoginResult) {
    pendingLogins.delete(uid);
    await provider.interactionFinished(req, res, { login }, { mergeWithLastSubmission: false });
  }

  // Entry point: oidc-provider redirects here when it needs the user to log in or consent.
  router.get(
    '/interaction/:uid',
    handler(async (req, res) => {
      const interaction = await details(req, res);
      const { prompt, params, session } = interaction;

      if (prompt.name === 'login') return renderLogin(req, res);

      if (prompt.name === 'consent') {
        const clientId = String(params.client_id);
        if (!FIRST_PARTY_CLIENTS.has(clientId) || !session?.accountId) {
          return provider.interactionFinished(req, res, { error: 'access_denied', error_description: 'Third-party apps are not enabled' });
        }
        // First-party app: grant what it asked for without showing a consent screen.
        const grant = interaction.grantId
          ? await provider.Grant.find(interaction.grantId)
          : new provider.Grant({ accountId: session.accountId, clientId });
        if (!grant) throw new HttpError(400, 'Grant not found');
        const missing = prompt.details as {
          missingOIDCScope?: string[];
          missingOIDCClaims?: string[];
          missingResourceScopes?: Record<string, string[]>;
        };
        if (missing.missingOIDCScope) grant.addOIDCScope(missing.missingOIDCScope.join(' '));
        if (missing.missingOIDCClaims) grant.addOIDCClaims(missing.missingOIDCClaims);
        for (const [indicator, scopes] of Object.entries(missing.missingResourceScopes ?? {})) {
          grant.addResourceScope(indicator, scopes.join(' '));
        }
        const grantId = await grant.save();
        return provider.interactionFinished(req, res, { consent: interaction.grantId ? {} : { grantId } }, { mergeWithLastSubmission: true });
      }

      throw new HttpError(400, `Unsupported prompt ${prompt.name}`);
    }),
  );

  router.post(
    '/interaction/:uid/login',
    handler(async (req, res) => {
      const interaction = await details(req, res);
      requireCsrf(interaction.uid, req.body.csrf);
      if (wantsPasskey(interaction.params)) {
        return renderLogin(req, res, { error: 'A passkey is required for this action.', status: 400 });
      }

      const email = normalizeEmail(String(req.body.email ?? ''));
      const password = String(req.body.password ?? '');
      const ip = req.ip ?? 'unknown';

      const wait = throttle.retryAfter(email, ip);
      if (wait > 0) {
        res.set('retry-after', String(wait));
        return renderLogin(req, res, { email, error: `Too many attempts. Try again in ${Math.ceil(wait / 60)} minutes.`, status: 429 });
      }

      const user = await users.findByEmail(email);
      // Always run the hash, even for unknown emails, so timing does not reveal which accounts exist.
      const valid = await verifyPassword(password, user?.passwordHash ?? (await getDummyHash()));
      if (!user || !valid) {
        throttle.recordFailure(email, ip);
        return renderLogin(req, res, { email, error: 'Invalid email or password.', status: 401 });
      }
      throttle.reset(email, ip);

      const login = { accountId: user.id, acr: ACR.PASSWORD, amr: ['pwd'] };
      if (user.passkeys.length === 0) {
        pendingLogins.set(interaction.uid, login);
        return res.redirect(303, `/interaction/${interaction.uid}/passkey-offer`);
      }
      return finishLogin(req, res, interaction.uid, login);
    }),
  );

  router.get(
    '/interaction/:uid/signup',
    handler(async (req, res) => {
      const interaction = await details(req, res);
      res.type('html').send(signupPage({ uid: interaction.uid, csrf: csrf.token(interaction.uid) }));
    }),
  );

  router.post(
    '/interaction/:uid/signup',
    handler(async (req, res) => {
      const interaction = await details(req, res);
      requireCsrf(interaction.uid, req.body.csrf);
      const name = String(req.body.name ?? '').trim();
      const email = normalizeEmail(String(req.body.email ?? ''));
      const password = String(req.body.password ?? '');
      const view = { uid: interaction.uid, csrf: csrf.token(interaction.uid), name, email };

      const problem =
        (!name || name.length > 100 ? 'Enter your name.' : null) ??
        (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ? 'Enter a valid email.' : null) ??
        passwordPolicyError(password, email);
      if (problem) return res.status(400).type('html').send(signupPage({ ...view, error: problem }));

      try {
        const user = await users.create({ name, email, password });
        pendingLogins.set(interaction.uid, { accountId: user.id, acr: ACR.PASSWORD, amr: ['pwd'] });
        return res.redirect(303, `/interaction/${interaction.uid}/passkey-offer`);
      } catch (error) {
        if (error instanceof EmailTakenError) {
          return res.status(409).type('html').send(signupPage({ ...view, error: 'An account with this email already exists. Sign in instead.' }));
        }
        throw error;
      }
    }),
  );

  router.get(
    '/interaction/:uid/passkey-offer',
    handler(async (req, res) => {
      const interaction = await details(req, res);
      const pending = pendingLogins.get(interaction.uid);
      const user = pending && (await users.findById(pending.accountId));
      if (!user) return res.redirect(303, `/interaction/${interaction.uid}`);
      res.type('html').send(passkeyOfferPage({ uid: interaction.uid, csrf: csrf.token(interaction.uid), name: user.name }));
    }),
  );

  router.post(
    '/interaction/:uid/passkey/skip',
    handler(async (req, res) => {
      const interaction = await details(req, res);
      requireCsrf(interaction.uid, req.body.csrf);
      const pending = pendingLogins.get(interaction.uid);
      if (!pending) return res.redirect(303, `/interaction/${interaction.uid}`);
      return finishLogin(req, res, interaction.uid, pending);
    }),
  );

  router.post(
    '/interaction/:uid/passkey/registration-options',
    handler(async (req, res) => {
      const interaction = await details(req, res);
      requireCsrf(interaction.uid, req.get('x-csrf-token'));
      const pending = pendingLogins.get(interaction.uid);
      const user = pending && (await users.findById(pending.accountId));
      if (!user) throw new HttpError(400, 'Sign in with your password first.');
      res.json(await passkeys.registrationOptions(interaction.uid, user));
    }),
  );

  router.post(
    '/interaction/:uid/passkey/registration',
    handler(async (req, res) => {
      const interaction = await details(req, res);
      requireCsrf(interaction.uid, req.get('x-csrf-token'));
      const pending = pendingLogins.get(interaction.uid);
      const user = pending && (await users.findById(pending.accountId));
      if (!pending || !user) throw new HttpError(400, 'Sign in with your password first.');
      await passkeys.verifyRegistration(interaction.uid, user, req.body);
      pendingLogins.delete(interaction.uid);
      // fetch() cannot follow a cross-origin redirect usefully, so return the URL for the page to navigate to.
      const redirectTo = await provider.interactionResult(req, res, { login: pending }, { mergeWithLastSubmission: false });
      res.json({ redirectTo });
    }),
  );

  router.post(
    '/interaction/:uid/passkey/authentication-options',
    handler(async (req, res) => {
      const interaction = await details(req, res);
      requireCsrf(interaction.uid, req.get('x-csrf-token'));
      res.json(await passkeys.authenticationOptions(interaction.uid));
    }),
  );

  router.post(
    '/interaction/:uid/passkey/authentication',
    handler(async (req, res) => {
      const interaction = await details(req, res);
      requireCsrf(interaction.uid, req.get('x-csrf-token'));
      const user = await passkeys.verifyAuthentication(interaction.uid, req.body);
      const login = { accountId: user.id, acr: ACR.PASSKEY, amr: ['hwk', 'user'] };
      const redirectTo = await provider.interactionResult(req, res, { login }, { mergeWithLastSubmission: false });
      res.json({ redirectTo });
    }),
  );

  router.get(
    '/interaction/:uid/abort',
    handler(async (req, res) => {
      await details(req, res);
      await provider.interactionFinished(req, res, { error: 'access_denied', error_description: 'The user cancelled the sign-in' }, {
        mergeWithLastSubmission: false,
      });
    }),
  );

  // Errors from these routes: JSON for fetch() calls, an HTML page for browser navigation.
  router.use('/interaction', (error: unknown, req: Request, res: Response, _next: NextFunction) => {
    const status =
      error instanceof HttpError ? error.status : error instanceof PasskeyError ? 400 : (error as { name?: string }).name === 'SessionNotFound' ? 400 : 500;
    const message =
      status === 500
        ? 'Unexpected error. Please start again.'
        : (error as { name?: string }).name === 'SessionNotFound'
          ? 'Your sign-in session expired. Go back to the app and start again.'
          : (error as Error).message;
    if (status === 500) console.error(error);
    if (req.is('application/json') || req.get('accept')?.includes('application/json')) {
      res.status(status).json({ error: message });
    } else {
      res.status(status).type('html').send(errorPage('Sign-in problem', message));
    }
  });

  return router;
}
