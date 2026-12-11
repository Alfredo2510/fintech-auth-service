import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { isoBase64URL } from '@simplewebauthn/server/helpers';
import type { User, UserStore } from '../users/user-store.js';

export interface RelyingParty {
  /** Domain the passkeys are bound to, e.g. "wallet.example.com" (or "localhost"). */
  id: string;
  name: string;
  /** Exact origin of the pages that call WebAuthn, e.g. "https://auth.wallet.example.com". */
  origin: string;
}

export class PasskeyError extends Error {}

interface PendingChallenge {
  challenge: string;
  purpose: 'registration' | 'authentication';
  expiresAt: number;
}

const CHALLENGE_TTL_MS = 5 * 60 * 1000;

/**
 * WebAuthn ceremonies. Challenges are bound to the OIDC interaction uid (which is itself
 * bound to the browser by a signed cookie), are single-use and expire after 5 minutes.
 */
export class PasskeyService {
  private readonly challenges = new Map<string, PendingChallenge>();

  constructor(
    private readonly users: UserStore,
    private readonly rp: RelyingParty,
  ) {}

  async registrationOptions(interactionUid: string, user: User): Promise<PublicKeyCredentialCreationOptionsJSON> {
    const options = await generateRegistrationOptions({
      rpName: this.rp.name,
      rpID: this.rp.id,
      userName: user.email,
      userDisplayName: user.name,
      userID: isoBase64URL.toBuffer(user.webauthnUserId),
      attestationType: 'none',
      excludeCredentials: user.passkeys.map((p) => ({ id: p.id, transports: p.transports })),
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    });
    this.remember(interactionUid, options.challenge, 'registration');
    return options;
  }

  async verifyRegistration(interactionUid: string, user: User, response: RegistrationResponseJSON): Promise<void> {
    const expectedChallenge = this.consume(interactionUid, 'registration');
    const result = await verifyRegistrationResponse({
      response,
      expectedChallenge,
      expectedOrigin: this.rp.origin,
      expectedRPID: this.rp.id,
      requireUserVerification: true,
    }).catch((error: Error) => {
      throw new PasskeyError(error.message);
    });
    if (!result.verified) throw new PasskeyError('Passkey registration could not be verified');

    const { credential, credentialDeviceType, credentialBackedUp } = result.registrationInfo;
    if (await this.users.findByPasskeyId(credential.id)) throw new PasskeyError('This passkey is already registered');
    await this.users.addPasskey(user.id, {
      id: credential.id,
      publicKey: credential.publicKey,
      counter: credential.counter,
      transports: credential.transports ?? [],
      deviceType: credentialDeviceType,
      backedUp: credentialBackedUp,
      createdAt: new Date(),
    });
  }

  /** Discoverable-credential login: no email needed, the authenticator offers the user's passkeys. */
  async authenticationOptions(interactionUid: string): Promise<PublicKeyCredentialRequestOptionsJSON> {
    const options = await generateAuthenticationOptions({ rpID: this.rp.id, userVerification: 'required' });
    this.remember(interactionUid, options.challenge, 'authentication');
    return options;
  }

  async verifyAuthentication(interactionUid: string, response: AuthenticationResponseJSON): Promise<User> {
    const expectedChallenge = this.consume(interactionUid, 'authentication');
    const user = await this.users.findByPasskeyId(response.id);
    const passkey = user?.passkeys.find((p) => p.id === response.id);
    if (!user || !passkey) throw new PasskeyError('Unknown passkey');
    if (response.response.userHandle && response.response.userHandle !== user.webauthnUserId) {
      throw new PasskeyError('Passkey does not belong to this user');
    }

    const result = await verifyAuthenticationResponse({
      response,
      expectedChallenge,
      expectedOrigin: this.rp.origin,
      expectedRPID: this.rp.id,
      credential: { id: passkey.id, publicKey: passkey.publicKey, counter: passkey.counter, transports: passkey.transports },
      requireUserVerification: true,
    }).catch((error: Error) => {
      throw new PasskeyError(error.message);
    });
    if (!result.verified) throw new PasskeyError('Passkey could not be verified');

    await this.users.updatePasskeyCounter(user.id, passkey.id, result.authenticationInfo.newCounter);
    return user;
  }

  private remember(uid: string, challenge: string, purpose: PendingChallenge['purpose']) {
    this.challenges.set(uid, { challenge, purpose, expiresAt: Date.now() + CHALLENGE_TTL_MS });
  }

  private consume(uid: string, purpose: PendingChallenge['purpose']): string {
    const pending = this.challenges.get(uid);
    this.challenges.delete(uid); // single use, even if verification fails
    if (!pending || pending.purpose !== purpose || pending.expiresAt < Date.now()) {
      throw new PasskeyError('The passkey challenge expired. Please try again.');
    }
    return pending.challenge;
  }
}
