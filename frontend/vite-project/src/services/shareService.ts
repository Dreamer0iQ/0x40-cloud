import { api } from '../api/axios';
import type {
    PublicFileMeta,
    SharedFile,
    PublicShareInfo,
    CreateShareRequest,
    CreateFolderShareRequest,
    CreateZKShareMeta,
} from '../types/share';

export type {
    PublicFileMeta,
    SharedFile,
    PublicShareInfo,
    CreateShareRequest,
    CreateFolderShareRequest,
    CreateZKShareMeta,
};

const getApiBaseUrl = (): string => {
    const base = api.defaults.baseURL || '/api';
    return base.endsWith('/') ? base.slice(0, -1) : base;
};

export const shareService = {
    // Public methods
    getPublicShare: async (token: string, signal?: AbortSignal): Promise<PublicShareInfo> => {
        const response = await api.get<PublicShareInfo>(
            `/public/share/${encodeURIComponent(token)}`,
            { signal }
        );
        return response.data;
    },

    unlockShare: async (token: string, password: string): Promise<{ unlocked: boolean }> => {
        const response = await api.post<{ unlocked: boolean }>(
            `/public/share/${encodeURIComponent(token)}/unlock`,
            { password }
        );
        return response.data;
    },

    getPublicPreviewUrl: (token: string, fileId?: string): string => {
        const base = `${getApiBaseUrl()}/public/share/${encodeURIComponent(token)}/preview`;
        return fileId ? `${base}?file_id=${encodeURIComponent(fileId)}` : base;
    },

    getPublicThumbnailUrl: (token: string, fileId: string): string => {
        return `${getApiBaseUrl()}/public/share/${encodeURIComponent(token)}/thumbnail/${encodeURIComponent(fileId)}`;
    },

    getPublicDownloadUrl: (token: string, fileId?: string): string => {
        const base = `${getApiBaseUrl()}/public/share/${encodeURIComponent(token)}/download`;
        return fileId ? `${base}?file_id=${encodeURIComponent(fileId)}` : base;
    },

    // Protected methods
    createShare: async (fileId: string, data: CreateShareRequest): Promise<SharedFile> => {
        const response = await api.post<SharedFile>(`/files/${encodeURIComponent(fileId)}/share`, data);
        return response.data;
    },

    createFolderShare: async (data: CreateFolderShareRequest): Promise<SharedFile> => {
        const response = await api.post<SharedFile>('/files/folder/share', data);
        return response.data;
    },

    createZKShare: async (
        encryptedBlob: Blob,
        meta: CreateZKShareMeta,
        signal?: AbortSignal
    ): Promise<SharedFile> => {
        const formData = new FormData();
        formData.append('file', encryptedBlob, `${meta.original_name}.0x40enc`);
        formData.append('object_key', meta.object_key);
        formData.append('original_name', meta.original_name);
        formData.append('mime_type', meta.mime_type || 'application/octet-stream');
        formData.append('plaintext_size', String(meta.size));
        formData.append('size', String(meta.size));
        if (meta.password) {
            formData.append('password', meta.password);
        }
        const resolvedExpiresAt =
            meta.expires_at ||
            (meta.expires_in_hours && meta.expires_in_hours > 0
                ? new Date(Date.now() + meta.expires_in_hours * 3600 * 1000).toISOString()
                : undefined);
        if (resolvedExpiresAt) {
            formData.append('expires_at', resolvedExpiresAt);
        }
        if (meta.expires_in_hours !== undefined && meta.expires_in_hours > 0) {
            formData.append('expires_in_hours', String(meta.expires_in_hours));
        }
        if (meta.download_limit !== undefined && meta.download_limit > 0) {
            formData.append('limit', String(meta.download_limit));
            formData.append('download_limit', String(meta.download_limit));
        }
        if (meta.allow_preview !== undefined) {
            formData.append('allow_preview', meta.allow_preview ? 'true' : 'false');
        }
        if (meta.burn_after_read) {
            formData.append('burn_after_read', 'true');
        }
        if (meta.sender_note && meta.sender_note.trim()) {
            formData.append('sender_note', meta.sender_note.trim());
        }

        const response = await api.post<SharedFile>('/shares/zk', formData, {
            headers: {
                'Content-Type': 'multipart/form-data',
            },
            signal,
        });
        return response.data;
    },

    listShares: async (): Promise<SharedFile[]> => {
        const response = await api.get<SharedFile[]>('/shares');
        return response.data || [];
    },

    revokeShare: async (token: string): Promise<void> => {
        await api.delete(`/shares/${encodeURIComponent(token)}`);
    },
};

