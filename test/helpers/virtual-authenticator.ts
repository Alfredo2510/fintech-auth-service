import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { isoCBOR } from '@simplewebauthn/server/helpers';
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';

const b64url = (bytes: Uint8Array | Buffer) => Buffer.from(bytes).toString('base64url');
const sha256 = (data: Uint8Array | string) => createHash('sha256').update(data).digest();

/**
 * A software passkey (platform authenticator) that speaks real WebAuthn:
 * ES256 key pair, CBOR attestation object ("none" format), authenticator data
 * with the UP + UV flags and a signature counter. Lets the test suite run the full
 * passkey ceremonies end to end without a browser.
 */
export class VirtualAuthenticator {
  private credential?: { id: Buffer; privateKey: KeyObject; userHandle: string; rpId: string };
  private counter = 0;

  constructor(private readonly origin: string) {}

  private authData(rpId: string, flags: number, attestedCredential?: Buffer): Buffer {
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(this.counter);
    return Buffer.concat([sha256(rpId), Buffer.from([flags]), counter, ...(attestedCredential ? [attestedCredential] : [])]);
  }

  private clientData(type: string, challenge: string): Buffer {
    return Buffer.from(JSON.stringify({ type, challenge, origin: this.origin, crossOrigin: false }));
  }

  create(options: PublicKeyCredentialCreationOptionsJSON): RegistrationResponseJSON {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = publicKey.export({ format: 'jwk' });
    const id = randomBytes(16);
    const rpId = options.rp.id!;

    // COSE_Key for ES256: kty=EC2(2), alg=ES256(-7), crv=P-256(1), x, y
    const coseKey = isoCBOR.encode(
      new Map<number, number | Uint8Array>([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, Buffer.from(jwk.x!, 'base64url')],
        [-3, Buffer.from(jwk.y!, 'base64url')],
      ]),
    );
    const idLength = Buffer.alloc(2);
    idLength.writeUInt16BE(id.length);
    const attested = Buffer.concat([Buffer.alloc(16) /* AAGUID */, idLength, id, Buffer.from(coseKey)]);
    // Flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) | AT (0x40) — a synced passkey
    const authData = this.authData(rpId, 0x01 | 0x04 | 0x08 | 0x10 | 0x40, attested);
    const attestationObject = isoCBOR.encode(
      new Map<string, string | Uint8Array | Map<string, never>>([
        ['fmt', 'none'],
        ['attStmt', new Map<string, never>()],
        ['authData', authData],
      ]),
    );

    this.credential = { id, privateKey, userHandle: options.user.id, rpId };
    return {
      id: b64url(id),
      rawId: b64url(id),
      type: 'public-key',
      response: {
        clientDataJSON: b64url(this.clientData('webauthn.create', options.challenge)),
        attestationObject: b64url(attestationObject),
        transports: ['internal', 'hybrid'],
      },
      clientExtensionResults: {},
      authenticatorAttachment: 'platform',
    };
  }

  get(options: PublicKeyCredentialRequestOptionsJSON, overrides: { origin?: string } = {}): AuthenticationResponseJSON {
    if (!this.credential) throw new Error('No passkey registered on this authenticator');
    this.counter += 1;
    const authData = this.authData(options.rpId ?? this.credential.rpId, 0x01 | 0x04 | 0x08 | 0x10);
    const clientDataJSON = overrides.origin
      ? Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: options.challenge, origin: overrides.origin }))
      : this.clientData('webauthn.get', options.challenge);
    const signature = sign('sha256', Buffer.concat([authData, sha256(clientDataJSON)]), this.credential.privateKey);
    return {
      id: b64url(this.credential.id),
      rawId: b64url(this.credential.id),
      type: 'public-key',
      response: {
        clientDataJSON: b64url(clientDataJSON),
        authenticatorData: b64url(authData),
        signature: b64url(signature),
        userHandle: this.credential.userHandle,
      },
      clientExtensionResults: {},
      authenticatorAttachment: 'platform',
    };
  }
}
