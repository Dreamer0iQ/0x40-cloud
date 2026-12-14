import { api } from '../api/axios';

export interface DropBox {
    id: number;
    token: string;
    title: string;
    description: string;
    folder_path: string;
    has_password: boolean;
    max_file_size: number;
    max_total_size: number;
    max_files: number;
    upload_count: number;
    total_uploaded_bytes: number;
    is_active: boolean;
    pq_public_key?: string;
    is_pq_encrypted?: boolean;
    pq_fingerprint?: string;
    expires_at?: string | null;
    created_at: string;
}

export interface CreateDropBoxRequest {
    title: string;
    description?: string;
    folder_path: string;
    password?: string;
    pq_public_key?: string;
    max_file_size?: number;
    max_total_size?: number;
    max_files?: number;
    expires_at?: string;
}

export interface PublicDropBoxInfo {
    token: string;
    title?: string;
    description?: string;
    has_password: boolean;
    locked: boolean;
    instance_name?: string;
    instance_tagline?: string;
    is_pq_encrypted?: boolean;
    pq_public_key?: string;
    pq_fingerprint?: string;
    max_file_size?: number;
    max_total_size?: number;
    remaining_bytes?: number;
    max_files?: number;
    upload_count?: number;
    expires_at?: string | null;
    created_at?: string;
}

export interface DropBoxPreEncryptedInitResponse {
    upload_token: string;
    object_key: string;
    pq_public_key?: string;
    expires_at?: string;
}

export interface PreEncryptedUploadMeta {
    uploadToken: string;
    originalFilename: string;
    originalMime: string;
    plaintextSha256: string;
    plaintextSize?: number;
    senderName?: string;
}

export interface DropBoxUploadReceipt {
    id: string;
    receipt_id?: string;
    original_name: string;
    size: number;
    mime_type: string;
    created_at: string;
    received_at?: string;
    sha256?: string;
    ciphertext_sha256?: string;
    plaintext_sha256_asserted?: string;
    sha256_source?: string;
    is_pq_encrypted?: boolean;
    pq_fingerprint?: string;
    receipt_signature?: string;
}

export interface DropBoxUploadProgress {
    percent: number;
    loadedBytes: number;
    totalBytes: number;
}

export const dropboxService = {
    // Protected owner endpoints
    createDropBox: async (data: CreateDropBoxRequest): Promise<DropBox> => {
        const response = await api.post<DropBox>('/dropboxes', data);
        return response.data;
    },

    listDropBoxes: async (): Promise<DropBox[]> => {
        const response = await api.get<DropBox[]>('/dropboxes');
        return response.data || [];
    },

    toggleDropBox: async (token: string): Promise<DropBox> => {
        const response = await api.patch<DropBox>(`/dropboxes/${encodeURIComponent(token)}/toggle`);
        return response.data;
    },

    deleteDropBox: async (token: string): Promise<void> => {
        await api.delete(`/dropboxes/${encodeURIComponent(token)}`);
    },

    // Public endpoints
    getPublicDropBox: async (token: string, signal?: AbortSignal): Promise<PublicDropBoxInfo> => {
        const response = await api.get<PublicDropBoxInfo>(`/public/drop/${encodeURIComponent(token)}`, {
            signal,
        });
        return response.data;
    },

    unlockDropBox: async (token: string, password: string): Promise<{ unlocked: boolean }> => {
        const response = await api.post<{ unlocked: boolean }>(
            `/public/drop/${encodeURIComponent(token)}/unlock`,
            { password }
        );
        return response.data;
    },

    initPreEncryptedUpload: async (
        token: string,
        signal?: AbortSignal
    ): Promise<DropBoxPreEncryptedInitResponse> => {
        const response = await api.post<DropBoxPreEncryptedInitResponse>(
            `/public/drop/${encodeURIComponent(token)}/init`,
            undefined,
            { signal }
        );
        return response.data;
    },

    uploadPreEncryptedToDropBox: async (
        token: string,
        encryptedBlob: Blob,
        meta: PreEncryptedUploadMeta,
        onProgress?: (percent: number, info?: DropBoxUploadProgress) => void,
        signal?: AbortSignal
    ): Promise<DropBoxUploadReceipt> => {
        const formData = new FormData();
        const encFilename = meta.originalFilename.endsWith('.0x40enc')
            ? meta.originalFilename
            : `${meta.originalFilename}.0x40enc`;
        formData.append('file', encryptedBlob, encFilename);
        formData.append('upload_token', meta.uploadToken);
        formData.append('original_filename', meta.originalFilename);
        formData.append('original_mime', meta.originalMime || 'application/octet-stream');
        formData.append('plaintext_sha256', meta.plaintextSha256);
        if (meta.plaintextSize !== undefined) {
            formData.append('plaintext_size', String(meta.plaintextSize));
        }
        const trimmedSender = meta.senderName?.trim();
        if (trimmedSender) {
            formData.append('sender_name', trimmedSender.slice(0, 64));
        }

        const response = await api.post<DropBoxUploadReceipt>(
            `/public/drop/${encodeURIComponent(token)}/upload`,
            formData,
            {
                headers: {
                    'Content-Type': 'multipart/form-data',
                    'X-0x40-PreEncrypted': '1',
                },
                signal,
                onUploadProgress: (progressEvent) => {
                    const total = progressEvent.total || encryptedBlob.size || 1;
                    const loaded = Math.min(progressEvent.loaded, total);
                    const percent = Math.round((loaded * 100) / total);
                    onProgress?.(percent, { percent, loadedBytes: loaded, totalBytes: total });
                },
            }
        );

        onProgress?.(100, {
            percent: 100,
            loadedBytes: encryptedBlob.size,
            totalBytes: encryptedBlob.size,
        });
        return response.data;
    },

    uploadToDropBox: async (
        token: string,
        file: File,
        onProgress?: (percent: number, info?: DropBoxUploadProgress) => void,
        senderName?: string,
        signal?: AbortSignal
    ): Promise<DropBoxUploadReceipt> => {
        const formData = new FormData();
        formData.append('file', file);
        const trimmedSender = senderName?.trim();
        if (trimmedSender) {
            formData.append('sender_name', trimmedSender.slice(0, 64));
        }

        const response = await api.post<DropBoxUploadReceipt>(
            `/public/drop/${encodeURIComponent(token)}/upload`,
            formData,
            {
                headers: {
                    'Content-Type': 'multipart/form-data',
                },
                signal,
                onUploadProgress: (progressEvent) => {
                    const total = progressEvent.total || file.size || 1;
                    const loaded = Math.min(progressEvent.loaded, total);
                    const percent = Math.round((loaded * 100) / total);
                    onProgress?.(percent, { percent, loadedBytes: loaded, totalBytes: total });
                },
            }
        );

        onProgress?.(100, { percent: 100, loadedBytes: file.size, totalBytes: file.size });
        return response.data;
    },
};

