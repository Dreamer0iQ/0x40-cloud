import axios, { AxiosError } from 'axios';
import type { AxiosResponse } from 'axios';

const API_BASE_URL = import.meta.env.VITE_API_URL || '/api';
const USER_UPDATED_EVENT = '0x40-user-updated';

function isStepUpEndpoint(apiRelative: string): boolean {
    return (
        apiRelative === '/auth/tokens' ||
        apiRelative === '/auth/change-password' ||
        apiRelative === '/auth/2fa/setup' ||
        apiRelative === '/auth/2fa/disable' ||
        /^\/auth\/passkeys\/register\/(?:begin|finish)$/.test(apiRelative) ||
        /^\/auth\/passkeys\/step-up\/(?:begin|finish)$/.test(apiRelative) ||
        /^\/auth\/passkeys\/[^/]+$/.test(apiRelative) ||
        /^\/auth\/passkeys\/[^/]+\/revoke$/.test(apiRelative) ||
        apiRelative === '/admin/crypto/pq-recovery/public-key' ||
        apiRelative === '/admin/crypto/manifest/sync' ||
        apiRelative === '/admin/crypto/rotate-kek' ||
        apiRelative === '/admin/maintenance/janitor' ||
        /^\/admin\/users\/[^/]+$/.test(apiRelative) ||
        /^\/admin\/users\/[^/]+\/delete$/.test(apiRelative) ||
        /^\/admin\/users\/[^/]+\/grant-step-up$/.test(apiRelative) ||
        /^\/admin\/users\/[^/]+\/shares\/[^/]+\/revoke$/.test(apiRelative) ||
        /^\/admin\/users\/[^/]+\/dropboxes\/[^/]+\/revoke$/.test(apiRelative) ||
        /^\/admin\/users\/[^/]+\/public-links\/revoke-all$/.test(apiRelative) ||
        apiRelative === '/admin/settings'
    );
}

function isStepUpCredentialMismatch(responseData: unknown): boolean {
    if (!responseData || typeof responseData !== 'object') return false;
    if ((responseData as { requires_2fa?: unknown }).requires_2fa === true) {
        return true;
    }
    const errMsg = (responseData as { error?: unknown }).error;
    if (typeof errMsg !== 'string') return false;
    return /\b(current password|invalid password|invalid 2fa|invalid totp|invalid verification code|step-up|re-auth|recent\s+(?:sso\s+)?(?:sign-?in|login|authentication)|passkey\s+(?:ceremony|verification|authentication)|authenticator\s+clone)\b/i.test(
        errMsg
    );
}

export function shouldClearAuthOn401(requestUrl?: string, responseData?: unknown): boolean {
    if (!requestUrl) return true;
    const withoutOrigin = requestUrl.replace(/^https?:\/\/[^/]+/i, '');
    const pathOnly = withoutOrigin.split('?')[0];
    const apiRelative = pathOnly.startsWith('/api/')
        ? pathOnly.slice('/api'.length)
        : pathOnly.startsWith('/')
          ? pathOnly
          : `/${pathOnly}`;

    if (
        apiRelative === '/auth/login' ||
        apiRelative === '/auth/login/2fa' ||
        apiRelative === '/auth/forward-login' ||
        apiRelative.startsWith('/auth/login/') ||
        apiRelative.startsWith('/auth/passkeys/login/') ||
        apiRelative.startsWith('/public/')
    ) {
        return false;
    }

    if (isStepUpEndpoint(apiRelative) && isStepUpCredentialMismatch(responseData)) {
        return false;
    }

    return true;
}

export const api = axios.create({
    baseURL: API_BASE_URL,
    headers: {
        'Content-Type': 'application/json',
    },
    withCredentials: true, // Important: send cookies with requests
});

// Интерсептор для обработки ошибок
api.interceptors.response.use(
    (response: AxiosResponse) => response,
    (error: AxiosError) => {
        if (
            error.response?.status === 401 &&
            shouldClearAuthOn401(error.config?.url, error.response?.data)
        ) {
            // Токен истек или невалиден — немедленно очищаем состояние AuthContext
            if (typeof sessionStorage !== 'undefined') {
                sessionStorage.removeItem('user');
            }
            if (typeof window !== 'undefined') {
                window.dispatchEvent(new CustomEvent(USER_UPDATED_EVENT, { detail: null }));
            }
        }
        return Promise.reject(error);
    }
);

export default api;
