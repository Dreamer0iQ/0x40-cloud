import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import ProtectedRoute from '../ProtectedRoute';
import { AuthProvider } from '../../contexts/AuthContext';
import { authService, USER_UPDATED_EVENT } from '../../services/authService';
import type { User } from '../../types/auth';

const sampleUser: User = {
  id: 1,
  username: 'alice',
  email: 'alice@example.com',
  role: 'user',
  storage_limit: 1024 * 1024 * 1024,
  totp_enabled: false,
  is_active: true,
  created_at: '2026-01-01T00:00:00Z',
};

function LoginProbe() {
  const location = useLocation();
  const state = location.state as { from?: { pathname?: string; search?: string } } | null;
  return (
    <div>
      <h1>Login Page</h1>
      <span data-testid="redirect-from">
        {state?.from ? `${state.from.pathname || ''}${state.from.search || ''}` : 'none'}
      </span>
    </div>
  );
}

describe('ProtectedRoute & AuthContext integration', () => {
  beforeEach(() => {
    window.history.pushState({}, '', '/');
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('redirects unauthenticated deep links to /login and preserves state.from', async () => {
    vi.spyOn(authService, 'getMe').mockRejectedValue(new Error('Unauthorized'));
    vi.spyOn(authService, 'clearCachedUser').mockImplementation(() => {});

    render(
      <MemoryRouter initialEntries={['/storage?path=%2FWork%2F']}>
        <AuthProvider>
          <Routes>
            <Route path="/login" element={<LoginProbe />} />
            <Route
              path="/storage"
              element={
                <ProtectedRoute>
                  <div>Secret Storage View</div>
                </ProtectedRoute>
              }
            />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText('Login Page')).toBeInTheDocument();
    expect(screen.getByTestId('redirect-from')).toHaveTextContent('/storage?path=%2FWork%2F');
    expect(screen.queryByText('Secret Storage View')).not.toBeInTheDocument();
  });

  it('unmounts protected view and redirects to /login when a 401 auth-clear event fires', async () => {
    vi.spyOn(authService, 'getMe').mockResolvedValue(sampleUser);

    render(
      <MemoryRouter initialEntries={['/storage?path=%2FDocs%2F']}>
        <AuthProvider>
          <Routes>
            <Route path="/login" element={<LoginProbe />} />
            <Route
              path="/storage"
              element={
                <ProtectedRoute>
                  <div>Protected Storage Content</div>
                </ProtectedRoute>
              }
            />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText('Protected Storage Content')).toBeInTheDocument();

    // Simulate axios 401 interceptor clearing auth state via USER_UPDATED_EVENT
    act(() => {
      window.dispatchEvent(new CustomEvent(USER_UPDATED_EVENT, { detail: null }));
    });

    await waitFor(() => {
      expect(screen.getByText('Login Page')).toBeInTheDocument();
    });
    expect(screen.queryByText('Protected Storage Content')).not.toBeInTheDocument();
    expect(screen.getByTestId('redirect-from')).toHaveTextContent('/storage?path=%2FDocs%2F');
  });

  it('redirects non-admin users away from requireAdmin routes to /dashboard', async () => {
    vi.spyOn(authService, 'getMe').mockResolvedValue(sampleUser);

    render(
      <MemoryRouter initialEntries={['/admin']}>
        <AuthProvider>
          <Routes>
            <Route path="/dashboard" element={<div>Dashboard Home</div>} />
            <Route
              path="/admin"
              element={
                <ProtectedRoute requireAdmin>
                  <div>Admin Console Secret</div>
                </ProtectedRoute>
              }
            />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText('Dashboard Home')).toBeInTheDocument();
    expect(screen.queryByText('Admin Console Secret')).not.toBeInTheDocument();
  });

  it('allows admin users onto requireAdmin routes', async () => {
    vi.spyOn(authService, 'getMe').mockResolvedValue({ ...sampleUser, role: 'admin' });

    render(
      <MemoryRouter initialEntries={['/admin']}>
        <AuthProvider>
          <Routes>
            <Route path="/dashboard" element={<div>Dashboard Home</div>} />
            <Route
              path="/admin"
              element={
                <ProtectedRoute requireAdmin>
                  <div>Admin Console Secret</div>
                </ProtectedRoute>
              }
            />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    );

    expect(await screen.findByText('Admin Console Secret')).toBeInTheDocument();
  });
});
