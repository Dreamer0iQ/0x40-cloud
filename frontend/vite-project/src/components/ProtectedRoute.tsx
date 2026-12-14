import { useEffect, type ReactNode } from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { useAuth } from '../contexts/useAuth';
import FullPageLoader from '../elements/FullPageLoader/FullPageLoader';

interface ProtectedRouteProps {
    children: ReactNode;
    requireAdmin?: boolean;
}

export default function ProtectedRoute({ children, requireAdmin = false }: ProtectedRouteProps) {
    const { user, loading, initialized, refreshUser } = useAuth();
    const location = useLocation();

    useEffect(() => {
        if (!initialized && !loading && !user) {
            void refreshUser();
        }
    }, [initialized, loading, user, refreshUser]);

    if (loading || (!initialized && !user)) {
        return <FullPageLoader />;
    }

    if (!user) {
        return <Navigate to="/login" state={{ from: location }} replace />;
    }

    if (requireAdmin && user.role !== 'admin') {
        return <Navigate to="/dashboard" replace />;
    }

    return <>{children}</>;
}
