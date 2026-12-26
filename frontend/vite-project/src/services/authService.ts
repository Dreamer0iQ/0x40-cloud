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
    SetupStatusResponse,
    SetupInitRequest,
    SetupInitResponse,
    AuthProvidersResponse,
    PasskeyInfo,
    StepUpCredentials,
} from '../types/auth';
import {
    isWebAuthnSupported,
    prepareCreationOptions,
    prepareRequestOptions,
    serializeAuthenticationCredential,
    serializeRegistrationCredential,
    type CredentialCreationOptionsJSON,
    type CredentialRequestOptionsJSON,
} from '../utils/webauthn';

export const USER_UPDATED_EVENT = '0x40-user-updated';

const notifyUserUpdated = (user: User | null) => {
    window.dispatchEvent(new CustomEvent(USER_UPDATED_EVENT, { detail: user }));
};

const getApiBaseUrl = (): string => {
    const base = api.defaults.baseURL || '/api';
    return base.endsWith('/') ? base.slice(0, -1) : base;
};

export const authService = {
    getSetupStatus: async (): Promise<SetupStatusResponse> => {
        const response = await api.get<SetupStatusResponse>('/setup/status');
        return response.data;
    },

    initSetup: async (data: SetupInitRequest): Promise<User> => {
        const response = await api.post<SetupInitResponse>('/setup/init', data);
        if (response.data.user) {
            authService.setCachedUser(response.data.user);
        }
        return response.data.user;
    },

    getAuthProviders: async (): Promise<AuthProvidersResponse> => {
        const response = await api.get<AuthProvidersResponse>('/auth/providers');
        return response.data;
    },

    getOIDCLoginUrl: (): string => {
        return `${getApiBaseUrl()}/auth/oidc/login`;
    },

    forwardAuthLogin: async (): Promise<User> => {
        const response = await api.post<{ user: User }>('/auth/forward-login');
        if (response.data.user) {
            authService.setCachedUser(response.data.user);
        }
        return response.data.user;
    },

    listPasskeys: async (): Promise<PasskeyInfo[]> => {
        const response = await api.get<{ passkeys?: PasskeyInfo[] } | PasskeyInfo[]>('/auth/passkeys');
        const data = response.data;
        if (Array.isArray(data)) return data;
        return data?.passkeys || [];
    },

    deletePasskey: async (id: string | number, stepUp: StepUpCredentials): Promise<void> => {
        const trimmedTotp = stepUp.totp_code?.trim();
        const body = {
            ...(stepUp.current_password !== undefined && stepUp.current_password !== ''
                ? { current_password: stepUp.current_password }
                : {}),
            ...(trimmedTotp ? { totp_code: trimmedTotp } : {}),
        };
        await api.post(`/auth/passkeys/${encodeURIComponent(String(id))}/revoke`, body);
    },

    registerPasskey: async (
        name: string,
        stepUp: StepUpCredentials
    ): Promise<PasskeyInfo | undefined> => {
        if (!isWebAuthnSupported()) {
            throw new Error('Passkeys (WebAuthn) are not supported in this browser context.');
        }

        const trimmedTotp = stepUp.totp_code?.trim();
        const stepUpBody = {
            ...(stepUp.current_password !== undefined && stepUp.current_password !== ''
                ? { current_password: stepUp.current_password }
                : {}),
            ...(trimmedTotp ? { totp_code: trimmedTotp } : {}),
        };

        const beginResp = await api.post<
            (CredentialCreationOptionsJSON | { options: CredentialCreationOptionsJSON }) & {
                ceremony_id?: string;
            }
        >('/auth/passkeys/register/begin', stepUpBody);

        const ceremonyId = beginResp.data?.ceremony_id;
        const creationOptions = prepareCreationOptions(beginResp.data);
        const credential = await navigator.credentials.create(creationOptions);
        if (!credential || credential.type !== 'public-key') {
            throw new Error('Browser did not return a valid passkey credential.');
        }

        const payload = serializeRegistrationCredential(credential as PublicKeyCredential);
        const label = name.trim() || 'Passkey';
        const finishResp = await api.post<{ passkey?: PasskeyInfo } & Partial<PasskeyInfo>>(
            `/auth/passkeys/register/finish?name=${encodeURIComponent(label)}`,
            payload,
            ceremonyId
                ? { headers: { 'X-WebAuthn-Ceremony-ID': ceremonyId } }
                : undefined
        );

        if (finishResp.data?.passkey) {
            return finishResp.data.passkey;
        }
        if (finishResp.data?.id !== undefined) {
            return finishResp.data as PasskeyInfo;
        }
        return undefined;
    },

    loginWithPasskey: async (email?: string): Promise<User> => {
        if (!isWebAuthnSupported()) {
            throw new Error('Passkeys (WebAuthn) are not supported in this browser context.');
        }

        const trimmedEmail = email?.trim();
        const beginResp = await api.post<
            (CredentialRequestOptionsJSON | { options: CredentialRequestOptionsJSON }) & {
                ceremony_id?: string;
            }
        >('/auth/passkeys/login/begin', trimmedEmail ? { email: trimmedEmail } : {});

        const ceremonyId = beginResp.data?.ceremony_id;
        const requestOptions = prepareRequestOptions(beginResp.data);
        const credential = await navigator.credentials.get(requestOptions);
        if (!credential || credential.type !== 'public-key') {
            throw new Error('Browser did not return a valid passkey assertion.');
        }

        const payload = serializeAuthenticationCredential(credential as PublicKeyCredential);
        const finishResp = await api.post<{ user: User }>(
            '/auth/passkeys/login/finish',
            payload,
            ceremonyId
                ? { headers: { 'X-WebAuthn-Ceremony-ID': ceremonyId } }
                : undefined
        );
        if (finishResp.data.user) {
            authService.setCachedUser(finishResp.data.user);
        }
        return finishResp.data.user;
    },

    verifyStepUpWithPasskey: async (): Promise<void> => {
        const beginResp = await api.post<
            (CredentialRequestOptionsJSON | { options: CredentialRequestOptionsJSON }) & {
                ceremony_id?: string;
            }
        >('/auth/passkeys/step-up/begin', {});

        const ceremonyId = beginResp.data?.ceremony_id;
        const requestOptions = prepareRequestOptions(beginResp.data);
        const credential = await navigator.credentials.get(requestOptions);
        if (!credential || credential.type !== 'public-key') {
            throw new Error('Browser did not return a valid passkey assertion.');
        }

        const payload = serializeAuthenticationCredential(credential as PublicKeyCredential);
        await api.post(
            '/auth/passkeys/step-up/finish',
            payload,
            ceremonyId ? { headers: { 'X-WebAuthn-Ceremony-ID': ceremonyId } } : undefined
        );
    },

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
        current_password: string | undefined,
        new_password: string,
        revoke_other_sessions?: boolean,
        totp_code?: string
    ): Promise<{ message: string }> => {
        const trimmedCode = totp_code?.trim();
        const response = await api.post<{ message: string }>('/auth/change-password', {
            ...(current_password ? { current_password } : {}),
            new_password,
            revoke_other_sessions,
            ...(trimmedCode ? { totp_code: trimmedCode } : {}),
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

    setup2FA: async (stepUp?: { current_password?: string }): Promise<Setup2FAResponse> => {
        const body =
            stepUp?.current_password !== undefined && stepUp.current_password !== ''
                ? { current_password: stepUp.current_password }
                : {};
        const response = await api.post<Setup2FAResponse>('/auth/2fa/setup', body);
        return response.data;
    },

    verify2FA: async (code: string): Promise<Verify2FAResponse> => {
        const response = await api.post<Verify2FAResponse>('/auth/2fa/verify', { code });
        return response.data;
    },

    disable2FA: async (
        password: string | undefined,
        code: string
    ): Promise<{ enabled: boolean }> => {
        const body = {
            ...(password ? { password } : {}),
            code,
        };
        const response = await api.post<{ enabled: boolean }>('/auth/2fa/disable', body);
        return response.data;
    },

    listTokens: async (): Promise<PersonalAccessToken[]> => {
        const response = await api.get<{ tokens: PersonalAccessToken[] }>('/auth/tokens');
        return response.data.tokens || [];
    },

    createToken: async (req: CreateTokenRequest): Promise<CreateTokenResponse> => {
        const { current_password, totp_code, ...rest } = req;
        const trimmedTotp = totp_code?.trim();
        const body = {
            ...rest,
            ...(current_password ? { current_password } : {}),
            ...(trimmedTotp ? { totp_code: trimmedTotp } : {}),
        };
        const response = await api.post<CreateTokenResponse>('/auth/tokens', body);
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

