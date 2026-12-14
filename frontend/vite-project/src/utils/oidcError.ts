const OIDC_ERROR_MESSAGES: Record<string, string> = {
    access_denied: 'Single Sign-On request was cancelled or denied by the identity provider.',
    invalid_state: 'Your sign-in session expired or could not be verified. Please try again.',
    invalid_token: 'Unable to verify your identity token. Please try signing in again.',
    exchange_failed: 'Unable to complete Single Sign-On with the identity provider. Please try again.',
    registration_disabled: 'Automatic account creation via SSO is disabled. Contact your administrator.',
    account_disabled: 'Your account has been deactivated. Contact your administrator.',
    identity_conflict: 'This email is already associated with an existing account using a different sign-in method.',
    oidc_disabled: 'Single Sign-On is not enabled on this server.',
    provider_error: 'The identity provider returned an error. Please try again.',
};

export const GENERIC_OIDC_ERROR_MESSAGE = 'Single Sign-On failed. Please try again.';

/**
 * Maps an `?oidc_error=` query parameter through a strict allowlist of known
 * error codes so arbitrary untrusted query strings can never be reflected into
 * the login banner (SEC-69).
 */
export function resolveOidcErrorMessage(code: string | null | undefined): string | null {
    if (!code) return null;
    const normalized = code.trim().toLowerCase();
    if (!normalized) return null;

    if (Object.prototype.hasOwnProperty.call(OIDC_ERROR_MESSAGES, normalized)) {
        return OIDC_ERROR_MESSAGES[normalized];
    }
    return GENERIC_OIDC_ERROR_MESSAGE;
}
