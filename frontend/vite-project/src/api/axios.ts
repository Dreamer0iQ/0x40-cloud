import axios, { AxiosError } from 'axios';
import type { AxiosResponse } from 'axios';

const API_BASE_URL = import.meta.env.VITE_API_URL || '/api';
const USER_UPDATED_EVENT = '0x40-user-updated';

export function shouldClearAuthOn401(requestUrl?: string): boolean {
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
        if (error.response?.status === 401 && shouldClearAuthOn401(error.config?.url)) {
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
