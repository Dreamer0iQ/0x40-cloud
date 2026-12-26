import { useEffect, useState } from 'react';
import { authService } from '../services/authService';

/**
 * Resolves whether OIDC login is enabled on this instance from `/api/auth/providers`.
 * - When `oidcEnabledProp` is explicitly passed (`boolean | null`), uses it directly so parent
 *   components can fetch once and pass the result down without duplicate requests.
 * - Otherwise fetches `authService.getAuthProviders()` at most once when `shouldFetch` is true,
 *   gracefully ignoring errors or partially mocked services in unit tests.
 */
export function useOidcEnabled(
    oidcEnabledProp?: boolean | null,
    shouldFetch = true
): boolean | null {
    const [fetchedOidcEnabled, setFetchedOidcEnabled] = useState<boolean | null>(null);
    const [fetched, setFetched] = useState(false);

    useEffect(() => {
        if (oidcEnabledProp !== undefined || !shouldFetch || fetched) {
            return;
        }
        if (typeof authService.getAuthProviders !== 'function') {
            return;
        }
        const request = authService.getAuthProviders();
        if (!request || typeof request.then !== 'function') {
            return;
        }
        let cancelled = false;
        void request
            .then((providers) => {
                if (cancelled) return;
                if (providers && typeof providers.oidc_enabled === 'boolean') {
                    setFetchedOidcEnabled(providers.oidc_enabled);
                }
                setFetched(true);
            })
            .catch(() => {
                if (!cancelled) {
                    setFetched(true);
                }
            });
        return () => {
            cancelled = true;
        };
    }, [oidcEnabledProp, shouldFetch, fetched]);

    if (oidcEnabledProp !== undefined) {
        return oidcEnabledProp;
    }
    return fetchedOidcEnabled;
}

/**
 * Checks whether passkey step-up re-verification is usable for the current user
 * (both instance `passkeys_enabled` is true and the user has >= 1 registered passkey).
 */
export function usePasskeyStepUpAvailable(
    shouldCheck = true,
    hasPasskeysProp?: boolean
): boolean {
    const [canUsePasskey, setCanUsePasskey] = useState(Boolean(hasPasskeysProp));

    useEffect(() => {
        if (hasPasskeysProp !== undefined) {
            setCanUsePasskey(hasPasskeysProp);
            return;
        }
        if (!shouldCheck) {
            return;
        }
        let cancelled = false;
        const check = async () => {
            try {
                let passkeysEnabled = false;
                if (typeof authService.getAuthProviders === 'function') {
                    const providers = await authService.getAuthProviders();
                    passkeysEnabled = Boolean(providers?.passkeys_enabled);
                }
                if (!passkeysEnabled || typeof authService.listPasskeys !== 'function') {
                    if (!cancelled) setCanUsePasskey(false);
                    return;
                }
                const list = await authService.listPasskeys();
                if (!cancelled) {
                    setCanUsePasskey(Array.isArray(list) && list.length > 0);
                }
            } catch {
                if (!cancelled) setCanUsePasskey(false);
            }
        };
        void check();
        return () => {
            cancelled = true;
        };
    }, [shouldCheck, hasPasskeysProp]);

    return hasPasskeysProp !== undefined ? hasPasskeysProp : canUsePasskey;
}
