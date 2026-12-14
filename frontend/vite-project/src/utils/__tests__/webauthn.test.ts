// @vitest-environment node
import { describe, it, expect } from 'vitest';
import {
  base64urlToBuffer,
  bufferToBase64url,
  formatWebAuthnError,
  prepareCreationOptions,
  prepareRequestOptions,
  type CredentialCreationOptionsJSON,
  type CredentialRequestOptionsJSON,
} from '../webauthn';

describe('webauthn utils', () => {
  describe('base64url round-trips', () => {
    it('handles empty buffers', () => {
      const encoded = bufferToBase64url(new Uint8Array(0));
      expect(encoded).toBe('');
      expect(new Uint8Array(base64urlToBuffer(encoded))).toEqual(new Uint8Array(0));
    });

    it('round-trips arbitrary bytes using URL-safe alphabet without padding', () => {
      // 0xfb, 0xff, 0xfe produce '+' and '/' in standard base64 and require padding for length 4
      const input = new Uint8Array([0xfb, 0xff, 0xfe, 0x00, 0x01, 0x02, 0x7f, 0x80, 0xde, 0xad]);
      const encoded = bufferToBase64url(input);
      expect(encoded).not.toMatch(/[+/=]/);

      const decoded = new Uint8Array(base64urlToBuffer(encoded));
      expect(decoded).toEqual(input);
    });

    it('round-trips payloads larger than the 32 KiB chunk size', () => {
      const input = new Uint8Array(40_000);
      for (let i = 0; i < input.length; i++) {
        input[i] = (i * 31) & 0xff;
      }
      const encoded = bufferToBase64url(input);
      const decoded = new Uint8Array(base64urlToBuffer(encoded));
      expect(decoded).toEqual(input);
    });
  });

  describe('prepareCreationOptions', () => {
    const sampleCreation: CredentialCreationOptionsJSON = {
      publicKey: {
        rp: { id: 'cloud.example.com', name: '0x40 Cloud' },
        user: {
          id: bufferToBase64url(new Uint8Array([10, 20, 30, 40])),
          name: 'alice@example.com',
          displayName: 'Alice',
        },
        challenge: bufferToBase64url(new Uint8Array([1, 2, 3, 4, 5, 6])),
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        timeout: 60_000,
        excludeCredentials: [
          {
            type: 'public-key',
            id: bufferToBase64url(new Uint8Array([99, 100, 101])),
            transports: ['internal'],
          },
        ],
      },
      mediation: 'optional',
    };

    it('decodes challenge, user.id, and excludeCredentials into ArrayBuffers', () => {
      const prepared = prepareCreationOptions(sampleCreation) as CredentialCreationOptions & {
        mediation?: CredentialMediationRequirement;
      };
      expect(prepared.mediation).toBe('optional');
      expect(prepared.publicKey?.timeout).toBe(60_000);
      expect(new Uint8Array(prepared.publicKey!.challenge as ArrayBuffer)).toEqual(
        new Uint8Array([1, 2, 3, 4, 5, 6])
      );
      expect(new Uint8Array(prepared.publicKey!.user.id as ArrayBuffer)).toEqual(
        new Uint8Array([10, 20, 30, 40])
      );
      expect(prepared.publicKey!.excludeCredentials).toHaveLength(1);
      expect(
        new Uint8Array(prepared.publicKey!.excludeCredentials![0].id as ArrayBuffer)
      ).toEqual(new Uint8Array([99, 100, 101]));
    });

    it('accepts nested { options } envelope returned by go-webauthn', () => {
      const prepared = prepareCreationOptions({ options: sampleCreation });
      expect(new Uint8Array(prepared.publicKey!.challenge as ArrayBuffer)).toEqual(
        new Uint8Array([1, 2, 3, 4, 5, 6])
      );
    });

    it('throws on invalid registration options', () => {
      expect(() =>
        prepareCreationOptions({ publicKey: {} } as CredentialCreationOptionsJSON)
      ).toThrow(/Invalid passkey registration options/);
    });
  });

  describe('prepareRequestOptions', () => {
    const sampleRequest: CredentialRequestOptionsJSON = {
      publicKey: {
        challenge: bufferToBase64url(new Uint8Array([9, 8, 7, 6])),
        rpId: 'cloud.example.com',
        timeout: 45_000,
        userVerification: 'preferred',
        allowCredentials: [
          {
            type: 'public-key',
            id: bufferToBase64url(new Uint8Array([42, 43])),
            transports: ['hybrid', 'internal'],
          },
        ],
      },
    };

    it('decodes challenge and allowCredentials from direct or wrapped payloads', () => {
      const direct = prepareRequestOptions(sampleRequest);
      expect(direct.publicKey?.rpId).toBe('cloud.example.com');
      expect(new Uint8Array(direct.publicKey!.challenge as ArrayBuffer)).toEqual(
        new Uint8Array([9, 8, 7, 6])
      );
      expect(
        new Uint8Array(direct.publicKey!.allowCredentials![0].id as ArrayBuffer)
      ).toEqual(new Uint8Array([42, 43]));

      const wrapped = prepareRequestOptions({ options: sampleRequest });
      expect(new Uint8Array(wrapped.publicKey!.challenge as ArrayBuffer)).toEqual(
        new Uint8Array([9, 8, 7, 6])
      );
    });

    it('throws when challenge is missing', () => {
      expect(() =>
        prepareRequestOptions({ publicKey: { challenge: '' } })
      ).toThrow(/Invalid passkey authentication options/);
    });
  });

  describe('formatWebAuthnError', () => {
    it('extracts API error response message first', () => {
      const err = { response: { data: { error: 'Passkey challenge expired' } } };
      expect(formatWebAuthnError(err, 'Fallback')).toBe('Passkey challenge expired');
    });

    it('maps standard WebAuthn DOMException names to friendly messages', () => {
      expect(formatWebAuthnError({ name: 'NotAllowedError' }, 'Fallback')).toMatch(/canceled or timed out/i);
      expect(formatWebAuthnError({ name: 'AbortError' }, 'Fallback')).toMatch(/canceled or timed out/i);
      expect(formatWebAuthnError({ name: 'InvalidStateError' }, 'Fallback')).toMatch(/already registered/i);
      expect(formatWebAuthnError({ name: 'SecurityError' }, 'Fallback')).toMatch(/HTTPS/i);
    });

    it('falls back to Error.message or provided fallback string', () => {
      expect(formatWebAuthnError(new Error('Custom boom'), 'Fallback')).toBe('Custom boom');
      expect(formatWebAuthnError(null, 'Fallback')).toBe('Fallback');
      expect(formatWebAuthnError({}, 'Fallback')).toBe('Fallback');
    });
  });
});
