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
