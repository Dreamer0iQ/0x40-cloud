import api from '../api/axios';
import type {
    AdminStats,
    AdminUserInfo,
    UpdateAdminUserRequest,
    SystemSettings,
    UpdateSystemSettingsRequest,
    PublicBranding,
    CryptoStatusResponse,
    RotateKEKResponse,
    PQKeypairGenerateResponse,
    ManifestSyncResponse,
    JanitorReport,
    AuditLogEntry,
    AuditLogListResponse,
    AuditVerifyResponse,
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

    getPublicBranding: async (): Promise<PublicBranding> => {
        const response = await api.get<PublicBranding>('/public/branding');
        return response.data;
    },

    sendTestNotification: async (): Promise<{ message: string }> => {
        const response = await api.post<{ message: string }>('/admin/notifications/test');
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

    getAuditLogs: async (params?: {
        action?: string;
        limit?: number;
        offset?: number;
    }): Promise<AuditLogListResponse> => {
        const query: Record<string, string | number> = {};
        if (params?.action) query.action = params.action;
        if (params?.limit !== undefined) query.limit = params.limit;
        if (params?.offset !== undefined) query.offset = params.offset;

        const response = await api.get<{
            entries?: AuditLogEntry[];
            logs?: AuditLogEntry[];
            total?: number;
            limit?: number;
            offset?: number;
        }>('/admin/audit', { params: query });

        const data = response.data || {};
        const entries = Array.isArray(data.entries)
            ? data.entries
            : Array.isArray(data.logs)
              ? data.logs
              : [];
        return {
            entries,
            total: typeof data.total === 'number' ? data.total : entries.length,
            limit: typeof data.limit === 'number' ? data.limit : (params?.limit ?? 25),
            offset: typeof data.offset === 'number' ? data.offset : (params?.offset ?? 0),
        };
    },

    verifyAuditChain: async (): Promise<AuditVerifyResponse> => {
        const response = await api.get<{
            valid: boolean;
            verified_count?: number;
            checked_entries?: number;
            count?: number;
            total_entries?: number;
            head_hash?: string;
            broken_at_id?: number | null;
            first_broken_id?: number;
            reason?: string;
            error?: string;
        }>('/admin/audit/verify');
        const data = response.data;
        return {
            valid: Boolean(data.valid),
            verified_count:
                typeof data.verified_count === 'number'
                    ? data.verified_count
                    : typeof data.checked_entries === 'number'
                      ? data.checked_entries
                      : typeof data.total_entries === 'number'
                        ? data.total_entries
                        : typeof data.count === 'number'
                          ? data.count
                          : 0,
            checked_entries: data.checked_entries,
            head_hash: data.head_hash,
            broken_at_id: data.broken_at_id ?? (data.first_broken_id || null),
            reason: data.reason,
            error: data.error || data.reason,
        };
    },
};

