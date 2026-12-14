import { lazy, Suspense, useCallback } from 'react';
import { BrowserRouter, Routes, Route, Navigate, useNavigate } from 'react-router-dom';
import Login from './pages/login/login';
import ProtectedRoute from './components/ProtectedRoute';
import ErrorBoundary from './components/ErrorBoundary';
import FullPageLoader from './elements/FullPageLoader/FullPageLoader';
import { ThemeProvider } from './contexts/ThemeContext';
import { ToastProvider } from './contexts/toastContext';
import { ConfirmProvider } from './contexts/confirmContext';
import { AuthProvider } from './contexts/AuthContext';
import { useAuth } from './contexts/useAuth';
import { authService } from './services/authService';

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

  const handleAuthSuccess = useCallback(async () => {
    const cached = authService.getCachedUser();
    if (cached) {
      setUser(cached);
    } else {
      await refreshUser();
    }
    navigate('/dashboard', { replace: true });
  }, [setUser, refreshUser, navigate]);

  return (
    <Suspense fallback={<FullPageLoader />}>
      <Routes>
        {/* Public routes */}
        <Route path="/setup" element={<SetupPage />} />
        <Route path="/login" element={<Login onAuthSuccess={() => void handleAuthSuccess()} />} />

        {/* Protected routes */}
        <Route
          path="/dashboard"
          element={
            <ProtectedRoute>
              <Dashboard />
            </ProtectedRoute>
          }
        />

        <Route
          path="/storage"
          element={
            <ProtectedRoute>
              <Storage />
            </ProtectedRoute>
          }
        />

        <Route
          path="/favourites"
          element={
            <ProtectedRoute>
              <Favourites />
            </ProtectedRoute>
          }
        />

        <Route
          path="/images"
          element={
            <ProtectedRoute>
              <Images />
            </ProtectedRoute>
          }
        />

        <Route
          path="/trash"
          element={
            <ProtectedRoute>
              <Trash />
            </ProtectedRoute>
          }
        />

        <Route
          path="/shared"
          element={
            <ProtectedRoute>
              <SharedFiles />
            </ProtectedRoute>
          }
        />

        <Route
          path="/settings"
          element={
            <ProtectedRoute>
              <Settings />
            </ProtectedRoute>
          }
        />

        <Route
          path="/admin"
          element={
            <ProtectedRoute requireAdmin>
              <Admin />
            </ProtectedRoute>
          }
        />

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

function App() {
  return (
    <ThemeProvider>
      <ToastProvider>
        <ConfirmProvider>
          <AuthProvider>
            <ErrorBoundary>
              <BrowserRouter>
                <AppRoutes />
              </BrowserRouter>
            </ErrorBoundary>
          </AuthProvider>
        </ConfirmProvider>
      </ToastProvider>
    </ThemeProvider>
  );
}

export default App;
