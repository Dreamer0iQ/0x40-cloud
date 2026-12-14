import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { authService, USER_UPDATED_EVENT } from '../services/authService';
import type { User } from '../types/auth';
import { AuthContext } from './useAuth';

function isPublicBootstrapPath(): boolean {
  if (typeof window === 'undefined') return true;
  const path = window.location.pathname;
  return (
    path === '/login' ||
    path === '/setup' ||
    path.startsWith('/share/') ||
    path.startsWith('/drop/')
  );
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const skipInitialFetch = isPublicBootstrapPath();
  const [user, setUserState] = useState<User | null>(null);
  const [loading, setLoading] = useState<boolean>(() => !skipInitialFetch);
  const [initialized, setInitialized] = useState<boolean>(false);
  const inFlightRef = useRef<Promise<User | null> | null>(null);

  const setUser = useCallback((next: User | null) => {
    setUserState(next);
    setInitialized(true);
    setLoading(false);
  }, []);

  const refreshUser = useCallback(async (): Promise<User | null> => {
    if (inFlightRef.current) {
      return inFlightRef.current;
    }

    setLoading(true);
    const request = authService
      .getMe()
      .then((me) => {
        setUserState(me);
        setInitialized(true);
        return me;
      })
      .catch(() => {
        authService.clearCachedUser();
        setUserState(null);
        setInitialized(true);
        return null;
      })
      .finally(() => {
        inFlightRef.current = null;
        setLoading(false);
      });

    inFlightRef.current = request;
    return request;
  }, []);

  const logout = useCallback(async (): Promise<void> => {
    await authService.logout();
    setUserState(null);
    setInitialized(true);
    setLoading(false);
  }, []);

  useEffect(() => {
    const onUserUpdated = (event: Event) => {
      const customEvent = event as CustomEvent<User | null>;
      const nextUser = customEvent.detail ?? null;
      setUserState(nextUser);
      if (nextUser) {
        setInitialized(true);
        setLoading(false);
      }
    };
    window.addEventListener(USER_UPDATED_EVENT, onUserUpdated);
    return () => {
      window.removeEventListener(USER_UPDATED_EVENT, onUserUpdated);
    };
  }, []);

  useEffect(() => {
    if (!skipInitialFetch) {
      void refreshUser();
    }
  }, [skipInitialFetch, refreshUser]);

  const value = useMemo(
    () => ({
      user,
      loading,
      initialized,
      refreshUser,
      setUser,
      logout,
    }),
    [user, loading, initialized, refreshUser, setUser, logout]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
