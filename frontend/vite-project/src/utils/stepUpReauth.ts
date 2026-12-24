export const OIDC_STEP_UP_URL = `${(import.meta.env.VITE_API_URL || '/api').replace(/\/$/, '')}/auth/oidc/login?step_up=1`;

export const FORWARD_AUTH_STEP_UP_GUIDANCE =
    'This session cannot complete step-up verification via header-only ForwardAuth. Set a local password in Settings → Profile & Password (or enable OIDC with auth_time) to perform sensitive actions.';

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
