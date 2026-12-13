import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import Login from './pages/login/login';
import SetupPage from './pages/setup/SetupPage';
import Dashboard from './pages/dashboard/dashboard';
import Storage from './pages/storage/storage';
import Favourites from './pages/favourites/favourites';
import Images from './pages/images/images';
import Trash from './pages/trash/trash';
import SharedFiles from './pages/shared/SharedFiles';
import DownloadPage from './pages/share/DownloadPage';
import DropBoxPage from './pages/drop/DropBoxPage';
import Settings from './pages/settings/Settings';
import Admin from './pages/admin/Admin';
import ProtectedRoute from './components/ProtectedRoute';
import { authService } from './services/authService';
import { ThemeProvider } from './contexts/ThemeContext';
import { ToastProvider } from './contexts/toastContext';
import { ConfirmProvider } from './contexts/confirmContext';

function App() {
  const handleLogout = async () => {
    await authService.logout();
    window.location.href = '/login';
  };

  return (
    <ThemeProvider>
      <ToastProvider>
        <ConfirmProvider>
          <BrowserRouter>
          <Routes>
            {/* Public routes */}
            <Route path="/setup" element={<SetupPage />} />
            <Route path="/login" element={<Login onAuthSuccess={() => {
              window.location.href = '/dashboard';
            }} />} />

            {/* Protected routes */}
            <Route path="/dashboard" element={
              <ProtectedRoute>
                <Dashboard onLogout={handleLogout} />
              </ProtectedRoute>
            } />

            <Route path="/storage" element={
              <ProtectedRoute>
                <Storage onLogout={handleLogout} />
              </ProtectedRoute>
            } />

            <Route path="/favourites" element={
              <ProtectedRoute>
                <Favourites />
              </ProtectedRoute>
            } />

            <Route path="/images" element={
              <ProtectedRoute>
                <Images />
              </ProtectedRoute>
            } />

            <Route path="/trash" element={
              <ProtectedRoute>
                <Trash />
              </ProtectedRoute>
            } />

            <Route path="/shared" element={
              <ProtectedRoute>
                <SharedFiles />
              </ProtectedRoute>
            } />

            <Route path="/settings" element={
              <ProtectedRoute>
                <Settings />
              </ProtectedRoute>
            } />

            <Route path="/admin" element={
              <ProtectedRoute requireAdmin>
                <Admin />
              </ProtectedRoute>
            } />

            <Route path="/share/:token" element={<DownloadPage />} />
            <Route path="/drop/:token" element={<DropBoxPage />} />

            {/* Root redirect */}
            <Route path="/" element={<Navigate to="/dashboard" replace />} />

            {/* 404 fallback */}
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
          </BrowserRouter>
        </ConfirmProvider>
      </ToastProvider>
    </ThemeProvider>
  );
}

export default App;
