import { api } from '../api/axios';

export interface PublicFileMeta {
    id: string;
    filename: string;
    original_name: string;
    size: number;
    mime_type: string;
    virtual_path?: string;
    has_thumbnail?: boolean;
    created_at?: string;
}

export interface SharedFile {
    id: number;
    created_at: string;
    updated_at: string;
    token: string;
    share_type: 'file' | 'folder';
    file_id?: string | null;
    folder_path?: string;
    folder_name?: string;
    user_id: number;
    has_password?: boolean;
    allow_preview?: boolean;
    burn_after_read?: boolean;
    downloads: number;
    limit?: number | null;
    expires_at?: string | null;
    file?: PublicFileMeta;
}

export interface PublicShareInfo {
    token: string;
    share_type: 'file' | 'folder';
    name: string;
    size: number;
    mime_type: string;
    has_password: boolean;
    locked: boolean;
    allow_preview: boolean;
    burn_after_read?: boolean;
    downloads: number;
    limit?: number | null;
    expires_at?: string | null;
    created_at: string;
    file?: PublicFileMeta;
    files?: PublicFileMeta[];
}

export interface CreateShareRequest {
    password?: string;
    limit?: number;
    expires_at?: string;
    allow_preview?: boolean;
    burn_after_read?: boolean;
}

export interface CreateFolderShareRequest extends CreateShareRequest {
    path: string;
}

const getApiBaseUrl = (): string => {
    const base = api.defaults.baseURL || '/api';
    return base.endsWith('/') ? base.slice(0, -1) : base;
};

export const shareService = {
    // Public methods
    getPublicShare: async (token: string): Promise<PublicShareInfo> => {
        const response = await api.get<PublicShareInfo>(`/public/share/${encodeURIComponent(token)}`);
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

    listShares: async (): Promise<SharedFile[]> => {
        const response = await api.get<SharedFile[]>('/shares');
        return response.data || [];
    },

    revokeShare: async (token: string): Promise<void> => {
        await api.delete(`/shares/${encodeURIComponent(token)}`);
    },
};
