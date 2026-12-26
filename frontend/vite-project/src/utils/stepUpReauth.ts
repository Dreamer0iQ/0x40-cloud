const API_BASE = (import.meta.env.VITE_API_URL || '/api').replace(/\/$/, '');

export const OIDC_STEP_UP_URL = `${API_BASE}/auth/oidc/login?step_up=1`;

export const FORWARD_AUTH_STEP_UP_GUIDANCE =
    'This session cannot complete step-up verification via header-only ForwardAuth. Verify with a registered Passkey (if enrolled), or ask an administrator to grant a temporary 15-minute step-up unlock in Admin → Users so you can set a local password or enroll a passkey.';

export function sanitizeOidcReturnTo(raw?: string | null): string {
    const trimmed = (raw || '').trim();
    if (!trimmed || trimmed.length > 512 || !trimmed.startsWith('/')) {
        return '/';
    }
    if (trimmed.startsWith('//') || trimmed.includes('\\') || trimmed.includes('://')) {
        return '/';
    }
    for (let i = 0; i < trimmed.length; i++) {
        const code = trimmed.charCodeAt(i);
        if (code < 0x20 || code === 0x7f) {
            return '/';
        }
    }
    const pathOnly = trimmed.split(/[?#]/, 1)[0].toLowerCase();
    if (
        pathOnly === '/login' ||
        pathOnly.startsWith('/login/') ||
        pathOnly === '/api' ||
        pathOnly.startsWith('/api/')
    ) {
        return '/';
    }
    return trimmed;
}

export function buildOidcStepUpUrl(returnTo?: string | null): string {
    const rawTarget =
        returnTo !== undefined
            ? returnTo
            : typeof window !== 'undefined'
              ? `${window.location.pathname}${window.location.search}`
              : '/';
    const safeTarget = sanitizeOidcReturnTo(rawTarget);
    if (safeTarget === '/') {
        return OIDC_STEP_UP_URL;
    }
    return `${OIDC_STEP_UP_URL}&return_to=${encodeURIComponent(safeTarget)}`;
}

export function isStepUpUnlockActive(unlockUntil?: string | null): boolean {
    if (!unlockUntil) return false;
    const ts = Date.parse(unlockUntil);
    return Number.isFinite(ts) && ts > Date.now();
}

export interface StepUpReauthError {
    isReauthRequired: boolean;
    message: string;
}

export function extractStepUpReauthError(
    err: unknown,
    fallbackMessage = 'Recent SSO sign-in required within the last 10 minutes.'
): StepUpReauthError {
    const errObj = err as {
        response?: {
            status?: number;
            data?: { error?: string; requires_reauth?: boolean };
        };
    };
    const status = errObj?.response?.status;
    const data = errObj?.response?.data;
    return {
        isReauthRequired: status === 403 && data?.requires_reauth === true,
        message: data?.error || fallbackMessage,
    };
}
