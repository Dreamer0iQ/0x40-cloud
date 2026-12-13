import api from '../api/axios';
import type {
    AdminStats,
    AdminUserInfo,
    UpdateAdminUserRequest,
    SystemSettings,
    UpdateSystemSettingsRequest,
    CryptoStatusResponse,
    RotateKEKResponse,
    PQKeypairGenerateResponse,
    ManifestSyncResponse,
    JanitorReport,
} from '../types/auth';

export const adminService = {
    getStats: async (): Promise<AdminStats> => {
        const response = await api.get<AdminStats>('/admin/stats');
        return response.data;
    },

    getUsers: async (): Promise<AdminUserInfo[]> => {
        const response = await api.get<{ users: AdminUserInfo[] }>('/admin/users');
        return response.data.users || [];
    },

    updateUser: async (id: number, data: UpdateAdminUserRequest): Promise<AdminUserInfo> => {
        const response = await api.patch<AdminUserInfo>(`/admin/users/${id}`, data);
        return response.data;
    },

    deleteUser: async (id: number): Promise<void> => {
        await api.delete(`/admin/users/${id}`);
    },

    getSettings: async (): Promise<SystemSettings> => {
        const response = await api.get<SystemSettings>('/admin/settings');
        return response.data;
    },

    updateSettings: async (data: UpdateSystemSettingsRequest): Promise<SystemSettings> => {
        const response = await api.patch<SystemSettings>('/admin/settings', data);
        return response.data;
    },

    getCryptoStatus: async (): Promise<CryptoStatusResponse> => {
        const response = await api.get<CryptoStatusResponse>('/admin/crypto/status');
        return response.data;
    },

    rotateKEK: async (): Promise<RotateKEKResponse> => {
        const response = await api.post<RotateKEKResponse>('/admin/crypto/rotate-kek');
        return response.data;
    },

    generatePQRecoveryKey: async (): Promise<PQKeypairGenerateResponse> => {
        const response = await api.post<PQKeypairGenerateResponse>('/admin/crypto/pq-recovery/generate');
        return response.data;
    },

    setPQRecoveryPublicKey: async (publicKey: string): Promise<CryptoStatusResponse> => {
        const response = await api.put<CryptoStatusResponse>('/admin/crypto/pq-recovery/public-key', {
            public_key: publicKey,
        });
        return response.data;
    },

    syncManifest: async (): Promise<ManifestSyncResponse> => {
        const response = await api.post<ManifestSyncResponse>('/admin/crypto/manifest/sync');
        return response.data;
    },

    runJanitor: async (dryRun: boolean): Promise<JanitorReport> => {
        const response = await api.post<JanitorReport>('/admin/maintenance/janitor', {
            dry_run: dryRun,
        });
        return response.data;
    },
};
