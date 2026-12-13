import api from '../api/axios';
import type {
    RegisterRequest,
    LoginRequest,
    LoginResult,
    User,
    SessionInfo,
    Setup2FAResponse,
    Verify2FAResponse,
    PersonalAccessToken,
    CreateTokenRequest,
    CreateTokenResponse,
} from '../types/auth';

export const USER_UPDATED_EVENT = '0x40-user-updated';

const notifyUserUpdated = (user: User | null) => {
    window.dispatchEvent(new CustomEvent(USER_UPDATED_EVENT, { detail: user }));
};

export const authService = {
    register: async (data: RegisterRequest): Promise<User> => {
        const response = await api.post<{ user: User }>('/auth/register', data);
        authService.setCachedUser(response.data.user);
        return response.data.user;
    },

    login: async (data: LoginRequest): Promise<LoginResult> => {
        const response = await api.post<LoginResult>('/auth/login', data);
        if (response.data.user) {
            authService.setCachedUser(response.data.user);
        }
        return response.data;
    },

    login2FA: async (challenge_token: string, code: string): Promise<User> => {
        const response = await api.post<{ user: User }>('/auth/login/2fa', {
            challenge_token,
            code,
        });
        authService.setCachedUser(response.data.user);
        return response.data.user;
    },

    getRegistrationStatus: async (): Promise<{ disabled: boolean }> => {
        const response = await api.get<{ disabled: boolean }>('/auth/registration-status');
        return response.data;
    },

    getMe: async (): Promise<User> => {
        const response = await api.get<User>('/auth/me');
        authService.setCachedUser(response.data);
        return response.data;
    },

    logout: async () => {
        try {
            await api.post('/auth/logout');
        } catch (error) {
            console.error('Logout error:', error);
        }
        authService.clearCachedUser();
    },

    changePassword: async (
        current_password: string,
        new_password: string,
        revoke_other_sessions?: boolean
    ): Promise<{ message: string }> => {
        const response = await api.post<{ message: string }>('/auth/change-password', {
            current_password,
            new_password,
            revoke_other_sessions,
        });
        return response.data;
    },

    getSessions: async (): Promise<SessionInfo[]> => {
        const response = await api.get<{ sessions: SessionInfo[] }>('/auth/sessions');
        return response.data.sessions || [];
    },

    revokeSession: async (sessionId: string): Promise<void> => {
        await api.delete(`/auth/sessions/${encodeURIComponent(sessionId)}`);
    },

    revokeOtherSessions: async (): Promise<void> => {
        await api.delete('/auth/sessions');
    },

    setup2FA: async (): Promise<Setup2FAResponse> => {
        const response = await api.post<Setup2FAResponse>('/auth/2fa/setup');
        return response.data;
    },

    verify2FA: async (code: string): Promise<Verify2FAResponse> => {
        const response = await api.post<Verify2FAResponse>('/auth/2fa/verify', { code });
        return response.data;
    },

    disable2FA: async (password: string, code: string): Promise<{ enabled: boolean }> => {
        const response = await api.post<{ enabled: boolean }>('/auth/2fa/disable', {
            password,
            code,
        });
        return response.data;
    },

    listTokens: async (): Promise<PersonalAccessToken[]> => {
        const response = await api.get<{ tokens: PersonalAccessToken[] }>('/auth/tokens');
        return response.data.tokens || [];
    },

    createToken: async (req: CreateTokenRequest): Promise<CreateTokenResponse> => {
        const response = await api.post<CreateTokenResponse>('/auth/tokens', req);
        return response.data;
    },

    revokeToken: async (id: string): Promise<void> => {
        await api.delete(`/auth/tokens/${encodeURIComponent(id)}`);
    },

    isAuthenticated: async (): Promise<boolean> => {
        try {
            await authService.getMe();
            return true;
        } catch {
            return false;
        }
    },

    getCachedUser: (): User | null => {
        try {
            const userStr = sessionStorage.getItem('user');
            return userStr ? (JSON.parse(userStr) as User) : null;
        } catch {
            return null;
        }
    },

    setCachedUser: (user: User) => {
        sessionStorage.setItem('user', JSON.stringify(user));
        notifyUserUpdated(user);
    },

    clearCachedUser: () => {
        sessionStorage.removeItem('user');
        notifyUserUpdated(null);
    },
};
