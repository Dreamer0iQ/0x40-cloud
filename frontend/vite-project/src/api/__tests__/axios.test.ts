import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { AxiosError, type AxiosAdapter, type InternalAxiosRequestConfig } from 'axios';
import api, { shouldClearAuthOn401 } from '../axios';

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
});
