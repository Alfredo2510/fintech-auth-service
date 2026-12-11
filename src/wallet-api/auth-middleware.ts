import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { errors as joseErrors, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from 'jose';

export interface AuthContext {
  /** User id for user tokens; the client id for machine (client credentials) tokens. */
  sub: string;
  clientId: string;
  scopes: Set<string>;
  roles: string[];
  acr: string | undefined;
  amr: string[];
  isMachine: boolean;
  claims: JWTPayload;
}

declare module 'express-serve-static-core' {
  interface Request {
    auth?: AuthContext;
  }
}

export interface AuthRule {
  scopes?: string[];
  roles?: string[];
  /** Only tokens issued to a user (authorization code flow). */
  user?: boolean;
  /** Only tokens issued to a backend client (client credentials flow). */
  machine?: boolean;
}

/** RFC 6750 §3: errors are described in the WWW-Authenticate header. */
export function bearerChallenge(res: Response, status: 401 | 403, params: Record<string, string> = {}) {
  const attrs = Object.entries({ realm: 'wallet-api', ...params })
    .map(([k, v]) => `${k}="${v.replace(/"/g, "'")}"`)
    .join(', ');
  res.set('www-authenticate', `Bearer ${attrs}`);
  res.status(status).json({ error: params.error ?? 'unauthorized', error_description: params.error_description ?? 'Authentication required' });
}

function describe(error: unknown): string {
  if (error instanceof joseErrors.JWTExpired) return 'The access token expired';
  if (error instanceof joseErrors.JWTClaimValidationFailed) return `Invalid "${error.claim}" claim`;
  if (error instanceof joseErrors.JWSSignatureVerificationFailed) return 'Invalid token signature';
  if (error instanceof joseErrors.JWKSNoMatchingKey) return 'Token signed with an unknown key';
  if (error instanceof joseErrors.JOSEAlgNotAllowed) return 'Token algorithm not allowed';
  return 'The access token is malformed or invalid';
}

/**
 * Validates RFC 9068 JWT access tokens locally (no call to the auth server per request):
 * signature via the issuer's JWKS (cached, re-fetched when an unknown `kid` appears),
 * `iss`, `aud`, `exp`, the `at+jwt` type (so an ID token cannot be used as an access token)
 * and a fixed algorithm allow-list (no "alg: none", no RS/HS confusion).
 */
export function createAuth(options: { issuer: string; audience: string; jwks: JWTVerifyGetKey }) {
  return function requireAuth(rule: AuthRule = {}): RequestHandler {
    return async (req: Request, res: Response, next: NextFunction) => {
      const header = req.get('authorization');
      if (!header?.startsWith('Bearer ')) return bearerChallenge(res, 401);

      let claims: JWTPayload;
      try {
        ({ payload: claims } = await jwtVerify(header.slice('Bearer '.length).trim(), options.jwks, {
          issuer: options.issuer,
          audience: options.audience,
          algorithms: ['ES256'],
          typ: 'at+jwt',
          clockTolerance: 5,
          requiredClaims: ['exp', 'iat', 'sub', 'client_id', 'jti'],
        }));
      } catch (error) {
        return bearerChallenge(res, 401, { error: 'invalid_token', error_description: describe(error) });
      }

      const auth: AuthContext = {
        sub: String(claims.sub),
        clientId: String(claims.client_id),
        scopes: new Set(String(claims.scope ?? '').split(' ').filter(Boolean)),
        roles: Array.isArray(claims.roles) ? claims.roles.map(String) : [],
        acr: typeof claims.acr === 'string' ? claims.acr : undefined,
        amr: Array.isArray(claims.amr) ? claims.amr.map(String) : [],
        isMachine: claims.sub === claims.client_id,
        claims,
      };

      if (rule.user && auth.isMachine) {
        return bearerChallenge(res, 403, { error: 'insufficient_scope', error_description: 'This endpoint requires a user token' });
      }
      if (rule.machine && !auth.isMachine) {
        return bearerChallenge(res, 403, { error: 'insufficient_scope', error_description: 'This endpoint is for backend services only' });
      }
      const missing = (rule.scopes ?? []).filter((s) => !auth.scopes.has(s));
      if (missing.length > 0) {
        return bearerChallenge(res, 403, {
          error: 'insufficient_scope',
          error_description: `Missing scope: ${missing.join(' ')}`,
          scope: (rule.scopes ?? []).join(' '),
        });
      }
      if (rule.roles && !rule.roles.some((r) => auth.roles.includes(r))) {
        return res.status(403).json({ error: 'forbidden', error_description: `Requires role: ${rule.roles.join(' or ')}` });
      }

      req.auth = auth;
      next();
    };
  };
}

/** RFC 9470 step-up challenge: the client should re-authenticate the user with a stronger method. */
export function stepUpChallenge(res: Response, acr: string, reason: string) {
  bearerChallenge(res, 401, { error: 'insufficient_user_authentication', error_description: reason, acr_values: acr });
}
