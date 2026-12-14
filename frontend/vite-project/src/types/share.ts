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
    sender_note?: string;
    is_zk?: boolean;
    zk_object_key?: string;
    zk_file_name?: string;
    zk_mime_type?: string;
    zk_size?: number;
    name?: string;
    downloads: number;
    limit?: number | null;
    expires_at?: string | null;
    file?: PublicFileMeta;
}

export interface PublicShareInfo {
    token: string;
    share_type: 'file' | 'folder';
    name?: string;
    filename?: string;
    size?: number;
    mime_type?: string;
    has_password: boolean;
    locked: boolean;
    allow_preview?: boolean;
    burn_after_read?: boolean;
    sender_note?: string;
    instance_name?: string;
    instance_tagline?: string;
    is_zk?: boolean;
    zk_object_key?: string;
    downloads?: number;
    limit?: number | null;
    expires_at?: string | null;
    created_at?: string;
    file?: PublicFileMeta;
    files?: PublicFileMeta[];
}

export interface CreateShareRequest {
    password?: string;
    limit?: number;
    expires_at?: string;
    allow_preview?: boolean;
    burn_after_read?: boolean;
    sender_note?: string;
}

export interface CreateFolderShareRequest extends CreateShareRequest {
    path: string;
}

export interface CreateZKShareMeta {
    object_key: string;
    original_name: string;
    mime_type: string;
    size: number;
    password?: string;
    expires_at?: string;
    expires_in_hours?: number;
    download_limit?: number;
    allow_preview?: boolean;
    burn_after_read?: boolean;
    sender_note?: string;
}
