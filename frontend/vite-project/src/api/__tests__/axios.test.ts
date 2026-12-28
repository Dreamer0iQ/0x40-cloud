import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { AxiosError, type AxiosAdapter, type InternalAxiosRequestConfig } from 'axios';
import api, { shouldClearAuthOn401 } from '../axios';
import { authService } from '../../services/authService';

describe('axios 401 AuthContext clearing (SEC-47)', () => {
    const originalAdapter = api.defaults.adapter;

    beforeEach(() => {
        sessionStorage.clear();
    });

    afterEach(() => {
        api.defaults.adapter = originalAdapter;
        vi.restoreAllMocks();
    });

    it('identifies endpoints that should vs should not clear AuthContext on 401', () => {
        expect(shouldClearAuthOn401('/files')).toBe(true);
        expect(shouldClearAuthOn401('/admin/users')).toBe(true);
        expect(shouldClearAuthOn401('/auth/me')).toBe(true);
        expect(shouldClearAuthOn401('/api/files/123')).toBe(true);

        expect(shouldClearAuthOn401('/auth/login')).toBe(false);
        expect(shouldClearAuthOn401('/auth/login/2fa')).toBe(false);
        expect(shouldClearAuthOn401('/auth/forward-login')).toBe(false);
        expect(shouldClearAuthOn401('/api/auth/forward-login')).toBe(false);
        expect(shouldClearAuthOn401('/api/auth/login')).toBe(false);
        expect(shouldClearAuthOn401('/api/auth/login/2fa')).toBe(false);
        expect(shouldClearAuthOn401('/auth/passkeys/login/finish')).toBe(false);
        expect(shouldClearAuthOn401('/public/share/tok/unlock')).toBe(false);
        expect(shouldClearAuthOn401('/api/public/drop/tok/unlock')).toBe(false);
    });

    it('clears sessionStorage and dispatches 0x40-user-updated(null) on protected 401', async () => {
        sessionStorage.setItem('user', JSON.stringify({ id: 1, username: 'alice' }));

        const events: Array<unknown> = [];
        const listener = (e: Event) => {
            events.push((e as CustomEvent).detail);
        };
        window.addEventListener('0x40-user-updated', listener);

        const mock401Adapter: AxiosAdapter = async (config: InternalAxiosRequestConfig) => {
            throw new AxiosError('Unauthorized', 'ERR_BAD_REQUEST', config, null, {
                status: 401,
                statusText: 'Unauthorized',
                headers: {},
                config,
                data: { error: 'session revoked' },
            });
        };
        api.defaults.adapter = mock401Adapter;

        try {
            await expect(api.get('/files')).rejects.toThrow();
            expect(sessionStorage.getItem('user')).toBeNull();
            expect(events).toEqual([null]);
        } finally {
            window.removeEventListener('0x40-user-updated', listener);
        }
    });

    it('does not clear sessionStorage or dispatch event on /auth/login or /public/ 401', async () => {
        sessionStorage.setItem('user', JSON.stringify({ id: 1, username: 'alice' }));

        const events: Array<unknown> = [];
        const listener = (e: Event) => {
            events.push((e as CustomEvent).detail);
        };
        window.addEventListener('0x40-user-updated', listener);

        const mock401Adapter: AxiosAdapter = async (config: InternalAxiosRequestConfig) => {
            throw new AxiosError('Unauthorized', 'ERR_BAD_REQUEST', config, null, {
                status: 401,
                statusText: 'Unauthorized',
                headers: {},
                config,
                data: { error: 'invalid credentials' },
            });
        };
        api.defaults.adapter = mock401Adapter;

        try {
            await expect(api.post('/auth/login', {})).rejects.toThrow();
            await expect(api.post('/auth/login/2fa', {})).rejects.toThrow();
            await expect(api.post('/public/share/abc/unlock', {})).rejects.toThrow();
            expect(sessionStorage.getItem('user')).not.toBeNull();
            expect(events).toEqual([]);
        } finally {
            window.removeEventListener('0x40-user-updated', listener);
        }
    });

    it('preserves session on step-up password/2FA 401 errors while still clearing session on genuine auth 401', async () => {
        expect(
            shouldClearAuthOn401('/auth/tokens', { error: 'current password is incorrect' })
        ).toBe(false);
        expect(
            shouldClearAuthOn401('/auth/passkeys/register/begin', { error: 'invalid 2FA code' })
        ).toBe(false);
        expect(
            shouldClearAuthOn401('/auth/passkeys/pk-123', { error: 'current password is incorrect' })
        ).toBe(false);
        expect(shouldClearAuthOn401('/auth/tokens', { error: 'unauthorized' })).toBe(true);
        expect(shouldClearAuthOn401('/auth/passkeys/pk-123', { error: 'session revoked' })).toBe(
            true
        );

        sessionStorage.setItem('user', JSON.stringify({ id: 1, username: 'alice' }));
        const events: Array<unknown> = [];
        const listener = (e: Event) => {
            events.push((e as CustomEvent).detail);
        };
        window.addEventListener('0x40-user-updated', listener);

        api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
            throw new AxiosError('Unauthorized', 'ERR_BAD_REQUEST', config, null, {
                status: 401,
                statusText: 'Unauthorized',
                headers: {},
                config,
                data: { error: 'current password is incorrect' },
            });
        };

        try {
            await expect(api.post('/auth/tokens', {})).rejects.toThrow();
            expect(sessionStorage.getItem('user')).not.toBeNull();
            expect(events).toEqual([]);
        } finally {
            window.removeEventListener('0x40-user-updated', listener);
        }
    });

    it('preserves session on step-up 401 for 2FA, passkey revoke, and all admin/crypto-admin control plane endpoints', () => {
        const stepUpEndpoints = [
            '/auth/2fa/setup',
            '/api/auth/2fa/setup',
            '/auth/2fa/disable',
            '/auth/passkeys/pk-42/revoke',
            '/api/auth/passkeys/pk-42/revoke',
            '/admin/crypto/pq-recovery/public-key',
            '/admin/crypto/manifest/sync',
            '/admin/crypto/rotate-kek',
            '/admin/maintenance/janitor',
            '/api/admin/maintenance/janitor',
            '/admin/users/7',
            '/admin/users/7/delete',
            '/api/admin/users/7/delete',
            '/admin/users/7/grant-step-up',
            '/api/admin/users/7/grant-step-up',
            '/admin/users/7/shares/99/revoke',
            '/api/admin/users/7/shares/99/revoke',
            '/admin/users/7/dropboxes/12/revoke',
            '/api/admin/users/7/dropboxes/12/revoke',
            '/admin/users/7/public-links/revoke-all',
            '/api/admin/users/7/public-links/revoke-all',
            '/admin/settings',
        ];

        for (const url of stepUpEndpoints) {
            expect(
                shouldClearAuthOn401(url, { error: 'current password is incorrect' }),
                `Expected ${url} to preserve session on wrong password`
            ).toBe(false);
            expect(
                shouldClearAuthOn401(url, { error: 'invalid 2FA code' }),
                `Expected ${url} to preserve session on invalid 2FA`
            ).toBe(false);
            expect(
                shouldClearAuthOn401(url, { error: 'step-up re-authentication required' }),
                `Expected ${url} to preserve session on step-up requirement`
            ).toBe(false);
            expect(
                shouldClearAuthOn401(url, { requires_2fa: true, error: 'verification required' }),
                `Expected ${url} to preserve session when requires_2fa is true`
            ).toBe(false);
            expect(
                shouldClearAuthOn401(url, { requires_2fa: true }),
                `Expected ${url} to preserve session when requires_2fa is true even without error string`
            ).toBe(false);
            expect(
                shouldClearAuthOn401(url, { error: 'session revoked' }),
                `Expected ${url} to still clear session on genuine auth 401`
            ).toBe(true);
            expect(
                shouldClearAuthOn401(url, { error: 'unauthorized' }),
                `Expected ${url} to still clear session on generic unauthorized 401`
            ).toBe(true);
        }

        // Collection GET /admin/users is NOT a step-up endpoint
        expect(
            shouldClearAuthOn401('/admin/users', { error: 'current password is incorrect' })
        ).toBe(true);
        expect(shouldClearAuthOn401('/files', { requires_2fa: true })).toBe(true);

        // Passkey register & step-up ceremony/verification failures preserve active session; genuine session 401 still logs out
        for (const stepUpUrl of [
            '/auth/passkeys/register/begin',
            '/auth/passkeys/register/finish',
            '/api/auth/passkeys/register/finish',
            '/auth/passkeys/step-up/begin',
            '/auth/passkeys/step-up/finish',
            '/api/auth/passkeys/step-up/finish',
        ]) {
            expect(
                shouldClearAuthOn401(stepUpUrl, { error: 'passkey verification failed' })
            ).toBe(false);
            expect(
                shouldClearAuthOn401(stepUpUrl, { error: 'passkey ceremony expired or invalid' })
            ).toBe(false);
            expect(
                shouldClearAuthOn401(stepUpUrl, { error: 'authenticator clone warning detected' })
            ).toBe(false);
            expect(shouldClearAuthOn401(stepUpUrl, { error: 'session revoked' })).toBe(true);
            expect(shouldClearAuthOn401(stepUpUrl, { error: 'unauthorized' })).toBe(true);
        }
    });

    it('omits password fields on passwordless SSO disable2FA, changePassword, and createToken requests', async () => {
        const captured: Array<{ url?: string; body: Record<string, unknown> }> = [];
        api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
            captured.push({
                url: config.url,
                body: typeof config.data === 'string' ? JSON.parse(config.data) : config.data,
            });
            return {
                status: 200,
                statusText: 'OK',
                headers: {},
                config,
                data: { enabled: false, message: 'ok', raw_token: 'tok', token: { id: '1' } },
            };
        };

        await authService.disable2FA(undefined, '654321');
        await authService.changePassword(undefined, 'FreshPass!2026', true, '123456');
        await authService.createToken({
            name: 'SSO CLI',
            scopes: ['files:read'],
            expires_in_days: 30,
            totp_code: ' 999888 ',
        });

        expect(captured[0]).toEqual({
            url: '/auth/2fa/disable',
            body: { code: '654321' },
        });
        expect(captured[1]).toEqual({
            url: '/auth/change-password',
            body: {
                new_password: 'FreshPass!2026',
                revoke_other_sessions: true,
                totp_code: '123456',
            },
        });
        expect(captured[2]).toEqual({
            url: '/auth/tokens',
            body: {
                name: 'SSO CLI',
                scopes: ['files:read'],
                expires_in_days: 30,
                totp_code: '999888',
            },
        });
    });

    it('revokes passkeys via POST /auth/passkeys/:id/revoke with JSON body and zero X-Step-Up headers (UTF-8 safe)', async () => {
        let capturedConfig: InternalAxiosRequestConfig | null = null;
        api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
            capturedConfig = config;
            return {
                status: 200,
                statusText: 'OK',
                headers: {},
                config,
                data: { message: 'passkey revoked' },
            };
        };

        await authService.deletePasskey('pk-99', {
            current_password: 'Пароль-密码-🔐!2026',
            totp_code: ' 123456 ',
        });

        expect(capturedConfig).not.toBeNull();
        expect(capturedConfig!.method?.toLowerCase()).toBe('post');
        expect(capturedConfig!.url).toBe('/auth/passkeys/pk-99/revoke');
        expect(JSON.parse(String(capturedConfig!.data))).toEqual({
            current_password: 'Пароль-密码-🔐!2026',
            totp_code: '123456',
        });

        const headerKeys = Object.keys(capturedConfig!.headers ?? {}).map((k) => k.toLowerCase());
        expect(headerKeys).not.toContain('x-step-up-password');
        expect(headerKeys).not.toContain('x-step-up-totp');
    });
});
