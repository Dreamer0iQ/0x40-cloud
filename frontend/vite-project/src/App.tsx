import { lazy, Suspense, useCallback, type ReactNode } from 'react';
import { BrowserRouter, Routes, Route, Navigate, useLocation, useNavigate } from 'react-router-dom';
import ProtectedRoute from './components/ProtectedRoute';
import AppLayout from './components/AppLayout';
import ErrorBoundary from './components/ErrorBoundary';
import FullPageLoader from './elements/FullPageLoader/FullPageLoader';
import { ThemeProvider } from './contexts/ThemeContext';
import { ToastProvider } from './contexts/toastContext';
import { ConfirmProvider } from './contexts/confirmContext';
import { AuthProvider } from './contexts/AuthContext';
import { useAuth } from './contexts/useAuth';
import { authService } from './services/authService';
import { resolveSafePostLoginPath } from './utils/pathUtils';

const Login = lazy(() => import('./pages/login/login'));
const SetupPage = lazy(() => import('./pages/setup/SetupPage'));
const Dashboard = lazy(() => import('./pages/dashboard/dashboard'));
const Storage = lazy(() => import('./pages/storage/storage'));
const Favourites = lazy(() => import('./pages/favourites/favourites'));
const Images = lazy(() => import('./pages/images/images'));
const Trash = lazy(() => import('./pages/trash/trash'));
const SharedFiles = lazy(() => import('./pages/shared/SharedFiles'));
const DownloadPage = lazy(() => import('./pages/share/DownloadPage'));
const DropBoxPage = lazy(() => import('./pages/drop/DropBoxPage'));
const Settings = lazy(() => import('./pages/settings/Settings'));
const Admin = lazy(() => import('./pages/admin/Admin'));

function AppRoutes() {
  const navigate = useNavigate();
  const { setUser, refreshUser } = useAuth();

  const handleAuthSuccess = useCallback(
    async (redirectTo?: string) => {
      const cached = authService.getCachedUser();
      if (cached) {
        setUser(cached);
      } else {
        await refreshUser();
      }
      navigate(resolveSafePostLoginPath(redirectTo), { replace: true });
    },
    [setUser, refreshUser, navigate]
  );

  return (
    <Suspense fallback={<FullPageLoader />}>
      <Routes>
        {/* Public routes */}
        <Route path="/setup" element={<SetupPage />} />
        <Route
          path="/login"
          element={<Login onAuthSuccess={(redirectTo) => void handleAuthSuccess(redirectTo)} />}
        />

        {/* Authenticated workspace routes sharing persistent AppLayout (ToolBar + SearchBar) */}
        <Route
          element={
            <ProtectedRoute>
              <AppLayout />
            </ProtectedRoute>
          }
        >
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/storage" element={<Storage />} />
          <Route path="/favourites" element={<Favourites />} />
          <Route path="/images" element={<Images />} />
          <Route path="/trash" element={<Trash />} />
          <Route path="/shared" element={<SharedFiles />} />
          <Route path="/settings" element={<Settings />} />
          <Route
            path="/admin"
            element={
              <ProtectedRoute requireAdmin>
                <Admin />
              </ProtectedRoute>
            }
          />
        </Route>

        <Route path="/share/:token" element={<DownloadPage />} />
        <Route path="/drop/:token" element={<DropBoxPage />} />

        {/* Root redirect */}
        <Route path="/" element={<Navigate to="/dashboard" replace />} />

        {/* 404 fallback */}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Suspense>
  );
}

function RouterErrorBoundary({ children }: { children: ReactNode }) {
  const location = useLocation();
  return <ErrorBoundary resetKey={location.pathname}>{children}</ErrorBoundary>;
}

function App() {
  return (
    <ThemeProvider>
      <ToastProvider>
        <ConfirmProvider>
          <AuthProvider>
            <BrowserRouter>
              <RouterErrorBoundary>
                <AppRoutes />
              </RouterErrorBoundary>
            </BrowserRouter>
          </AuthProvider>
        </ConfirmProvider>
      </ToastProvider>
    </ThemeProvider>
  );
}

export default App;
