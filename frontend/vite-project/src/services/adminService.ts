import api from '../api/axios';
import type {
    AdminStats,
    AdminUserInfo,
    AdminUserPublicLinks,
    UpdateAdminUserRequest,
    SystemSettings,
    UpdateSystemSettingsRequest,
    PublicBranding,
    CryptoStatusResponse,
    RotateKEKResponse,
    ManifestSyncResponse,
    JanitorReport,
    AuditLogEntry,
    AuditLogListResponse,
    AuditVerifyResponse,
    StepUpCredentials,
} from '../types/auth';

function buildStepUpBody(stepUp?: StepUpCredentials): Record<string, string> {
    const body: Record<string, string> = {};
    if (stepUp?.current_password !== undefined && stepUp.current_password !== '') {
        body.current_password = stepUp.current_password;
    }
    const trimmedTotp = stepUp?.totp_code?.trim();
    if (trimmedTotp) {
        body.totp_code = trimmedTotp;
    }
    return body;
}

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
        const { current_password, totp_code, ...fields } = data;
        const payload = {
            ...fields,
            ...buildStepUpBody({ current_password, totp_code }),
        };
        const response = await api.patch<AdminUserInfo>(`/admin/users/${id}`, payload);
        return response.data;
    },

    deleteUser: async (id: number, stepUp?: StepUpCredentials): Promise<void> => {
        await api.post(`/admin/users/${id}/delete`, buildStepUpBody(stepUp));
    },

    getUserPublicLinks: async (userId: number): Promise<AdminUserPublicLinks> => {
        const response = await api.get<AdminUserPublicLinks>(`/admin/users/${userId}/public-links`);
        return {
            shares: response.data?.shares || [],
            drop_boxes: response.data?.drop_boxes || [],
        };
    },

    revokeUserShare: async (
        userId: number,
        shareId: number,
        stepUp?: StepUpCredentials
    ): Promise<void> => {
        await api.post(`/admin/users/${userId}/shares/${shareId}/revoke`, buildStepUpBody(stepUp));
    },

    revokeUserDropBox: async (
        userId: number,
        dropBoxId: number,
        stepUp?: StepUpCredentials
    ): Promise<void> => {
        await api.post(
            `/admin/users/${userId}/dropboxes/${dropBoxId}/revoke`,
            buildStepUpBody(stepUp)
        );
    },

    revokeAllUserPublicLinks: async (
        userId: number,
        stepUp?: StepUpCredentials
    ): Promise<{ shares_revoked: number; drop_boxes_revoked: number }> => {
        const response = await api.post<{ shares_revoked: number; drop_boxes_revoked: number }>(
            `/admin/users/${userId}/public-links/revoke-all`,
            buildStepUpBody(stepUp)
        );
        return response.data;
    },

    grantStepUpUnlock: async (
        userId: number,
        stepUp?: StepUpCredentials,
        durationMinutes = 15
    ): Promise<{ message?: string; step_up_unlock_until: string }> => {
        const response = await api.post<{ message?: string; step_up_unlock_until: string }>(
            `/admin/users/${userId}/grant-step-up`,
            {
                duration_minutes: durationMinutes,
                ...buildStepUpBody(stepUp),
            }
        );
        return response.data;
    },

    getSettings: async (): Promise<SystemSettings> => {
        const response = await api.get<SystemSettings>('/admin/settings');
        return response.data;
    },

    updateSettings: async (data: UpdateSystemSettingsRequest): Promise<SystemSettings> => {
        const { current_password, totp_code, ...fields } = data;
        const payload = {
            ...fields,
            ...buildStepUpBody({ current_password, totp_code }),
        };
        const response = await api.patch<SystemSettings>('/admin/settings', payload);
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

    rotateKEK: async (stepUp?: StepUpCredentials): Promise<RotateKEKResponse> => {
        const response = await api.post<RotateKEKResponse>(
            '/admin/crypto/rotate-kek',
            buildStepUpBody(stepUp)
        );
        return response.data;
    },

    setPQRecoveryPublicKey: async (
        publicKey: string,
        stepUp?: StepUpCredentials
    ): Promise<CryptoStatusResponse> => {
        const response = await api.put<CryptoStatusResponse>(
            '/admin/crypto/pq-recovery/public-key',
            {
                public_key: publicKey,
                ...buildStepUpBody(stepUp),
            }
        );
        return response.data;
    },

    syncManifest: async (stepUp?: StepUpCredentials): Promise<ManifestSyncResponse> => {
        const response = await api.post<ManifestSyncResponse>(
            '/admin/crypto/manifest/sync',
            buildStepUpBody(stepUp)
        );
        return response.data;
    },

    runJanitor: async (dryRun: boolean, stepUp?: StepUpCredentials): Promise<JanitorReport> => {
        const response = await api.post<JanitorReport>('/admin/maintenance/janitor', {
            dry_run: dryRun,
            ...buildStepUpBody(stepUp),
        });
        return response.data;
    },

    getAuditLogs: async (
        params?: {
            action?: string;
            limit?: number;
            offset?: number;
        },
        signal?: AbortSignal
    ): Promise<AuditLogListResponse> => {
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
        }>('/admin/audit', { params: query, signal });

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

