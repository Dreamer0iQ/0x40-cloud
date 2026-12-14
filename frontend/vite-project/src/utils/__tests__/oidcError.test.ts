// @vitest-environment node
import { describe, it, expect } from 'vitest';
import {
    GENERIC_OIDC_ERROR_MESSAGE,
    resolveOidcErrorMessage,
} from '../oidcError';

describe('resolveOidcErrorMessage (SEC-69)', () => {
    it('returns null when oidc_error is absent or empty', () => {
        expect(resolveOidcErrorMessage(null)).toBeNull();
        expect(resolveOidcErrorMessage(undefined)).toBeNull();
        expect(resolveOidcErrorMessage('')).toBeNull();
        expect(resolveOidcErrorMessage('   ')).toBeNull();
    });

    it('maps allowlisted error codes to canonical messages (case-insensitive)', () => {
        expect(resolveOidcErrorMessage('access_denied')).toContain('cancelled or denied');
        expect(resolveOidcErrorMessage('INVALID_STATE')).toContain('session expired');
        expect(resolveOidcErrorMessage(' registration_disabled ')).toContain('Automatic account creation');
        expect(resolveOidcErrorMessage('account_disabled')).toContain('deactivated');
        expect(resolveOidcErrorMessage('identity_conflict')).toContain('already associated');
    });

    it('never reflects arbitrary spoofed phishing text from query string', () => {
        const spoofed = 'URGENT: Account compromised! Call +1-800-555-0199 immediately.';
        const resolved = resolveOidcErrorMessage(spoofed);
        expect(resolved).toBe(GENERIC_OIDC_ERROR_MESSAGE);
        expect(resolved).not.toContain('800-555');
        expect(resolved).not.toContain('URGENT');
    });

    it('blocks Object.prototype keys from resolving to functions', () => {
        expect(resolveOidcErrorMessage('toString')).toBe(GENERIC_OIDC_ERROR_MESSAGE);
        expect(resolveOidcErrorMessage('constructor')).toBe(GENERIC_OIDC_ERROR_MESSAGE);
        expect(resolveOidcErrorMessage('__proto__')).toBe(GENERIC_OIDC_ERROR_MESSAGE);
        expect(resolveOidcErrorMessage('hasOwnProperty')).toBe(GENERIC_OIDC_ERROR_MESSAGE);
    });
});
