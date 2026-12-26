import type { SharedFile } from './share';

export type UserRole = 'admin' | 'user';

export interface User {
    id: number;
    username: string;
    email: string;
    role: UserRole;
    is_active: boolean;
    storage_limit: number;
    totp_enabled: boolean;
    has_local_password?: boolean;
    step_up_unlock_until?: string | null;
    created_at: string;
}

export interface RegisterRequest {
    username: string;
    email: string;
    password: string;
    confirm_password: string;
}

export interface LoginRequest {
    email: string;
    password: string;
}

export interface AuthResponse {
    token?: string;
    user: User;
}

export interface LoginResult {
    user?: User;
    requires_2fa?: boolean;
    challenge_token?: string;
}

export interface SessionInfo {
    id: string;
    user_agent: string;
    ip_address: string;
    last_used_at: string;
    created_at: string;
    expires_at: string;
    is_current: boolean;
}

export interface Setup2FAResponse {
    secret: string;
    otpauth_url: string;
}

export interface Verify2FAResponse {
    enabled: boolean;
    backup_codes: string[];
}

export interface AdminStats {
    total_users: number;
    active_users: number;
    total_files: number;
    total_used_bytes: number;
    storage_backend: 'local' | 's3' | string;
    storage_info?: Record<string, unknown>;
    physical_total: number;
    physical_free: number;
}

export interface AdminUserInfo {
    id: number;
    username: string;
    email: string;
    role: UserRole;
    is_active: boolean;
    has_local_password?: boolean;
    totp_enabled: boolean;
    step_up_unlock_until?: string | null;
    storage_limit: number;
    effective_limit: number;
    used_bytes: number;
    file_count: number;
    created_at: string;
}

export interface AdminUserDropBoxItem {
    id: number;
    token: string;
    title: string;
    folder_path: string;
    has_password: boolean;
    is_active: boolean;
    is_pq_encrypted: boolean;
    upload_count: number;
    max_files?: number | null;
    total_uploaded_bytes: number;
    max_total_size: number;
    expires_at?: string | null;
    created_at: string;
}

export interface AdminUserPublicLinks {
    shares: SharedFile[];
    drop_boxes: AdminUserDropBoxItem[];
}

export interface UpdateAdminUserRequest {
    storage_limit?: number;
    role?: UserRole;
    is_active?: boolean;
    current_password?: string;
    totp_code?: string;
}

export interface SystemSettings {
    disable_registration: boolean;
    default_storage_limit: number;
    max_upload_size: number;
    trash_retention_days?: number;
    max_versions_per_file?: number;
    instance_name?: string;
    instance_tagline?: string;
    webhook_url?: string;
    webhook_secret_configured?: boolean;
    telegram_chat_id?: string;
    telegram_bot_configured?: boolean;
    ntfy_url?: string;
    ntfy_topic?: string;
}

export interface UpdateSystemSettingsRequest {
    disable_registration?: boolean;
    default_storage_limit?: number;
    max_upload_size?: number;
    trash_retention_days?: number;
    max_versions_per_file?: number;
    instance_name?: string;
    instance_tagline?: string;
    webhook_url?: string;
    webhook_secret?: string;
    telegram_bot_token?: string;
    telegram_chat_id?: string;
    ntfy_url?: string;
    ntfy_topic?: string;
    current_password?: string;
    totp_code?: string;
}

export interface PublicBranding {
    instance_name: string;
    instance_tagline: string;
}

export interface EncryptionKeyInfo {
    kek_id: number;
    is_active: boolean;
    created_at: string;
    rotated_at?: string | null;
}

export interface CryptoStatusResponse {
    tls_pqc_group: string;
    at_rest_cipher: string;
    hybrid_kem: string;
    active_kek_id: number;
    total_kek_versions: number;
    kek_versions: EncryptionKeyInfo[];
    pq_recovery_configured: boolean;
    pq_recovery_fingerprint?: string;
    pq_recovery_public_key?: string;
    manifest_exists: boolean;
    manifest_size: number;
    manifest_updated_at?: string | null;
}

export interface RotateKEKResponse {
    active_kek_id: number;
    created_at: string;
    manifest_synced?: boolean;
}

export interface PQKeypairGenerateResponse {
    public_key: string;
    private_key: string;
    fingerprint: string;
}

export interface ManifestSyncResponse {
    object_key: string;
    size: number;
    files_count: number;
    versions_count: number;
    keks_count: number;
    synced_at: string;
    fingerprint: string;
}

export interface JanitorReport {
    dry_run: boolean;
    trashed_purged: number;
    orphans_found: number;
    orphans_deleted: number;
    bytes_reclaimed: number;
    expired_shares_deleted: number;
    expired_tokens_deleted: number;
    expired_sessions_deleted: number;
    duration_ms: number;
    ran_at: string;
}

export type TokenScope =
    | 'files:read'
    | 'files:write'
    | 'shares:write'
    | 'dav:read'
    | 'dav:write';

export interface PersonalAccessToken {
    id: string;
    name: string;
    prefix: string;
    scopes: TokenScope[];
    last_used_at?: string | null;
    expires_at?: string | null;
    created_at: string;
}

export interface StepUpCredentials {
    current_password?: string;
    totp_code?: string;
}

export interface CreateTokenRequest {
    name: string;
    scopes: TokenScope[];
    expires_in_days?: number;
    current_password?: string;
    totp_code?: string;
}

export interface CreateTokenResponse {
    token: PersonalAccessToken;
    raw_token: string;
}

export interface SetupStatusResponse {
    needs_setup: boolean;
    db_driver?: string;
    storage_backend?: string;
    version?: string;
}

export interface SetupInitRequest {
    username: string;
    email: string;
    password: string;
    confirm_password?: string;
    disable_registration?: boolean;
}

export interface SetupInitResponse {
    user: User;
    message?: string;
}

export interface AuthProvidersResponse {
    password_enabled?: boolean;
    registration_enabled?: boolean;
    registration_disabled?: boolean;
    passkeys_enabled: boolean;
    oidc_enabled: boolean;
    oidc_display_name?: string;
    forward_auth_enabled: boolean;
    forward_auth_display_name?: string;
}

export interface PasskeyInfo {
    id: string | number;
    name: string;
    credential_id?: string;
    sign_count?: number;
    transports?: string[];
    backup_eligible?: boolean;
    backup_state?: boolean;
    last_used_at?: string | null;
    created_at: string;
}

export interface AuditLogEntry {
    id: number;
    created_at: string;
    actor_id?: number;
    actor_username?: string;
    action: string;
    target?: string;
    ip_address?: string;
    metadata_json?: string;
    prev_hash?: string;
    entry_hash: string;
}

export interface AuditLogListResponse {
    entries: AuditLogEntry[];
    total: number;
    limit: number;
    offset: number;
}

export interface AuditVerifyResponse {
    valid: boolean;
    verified_count: number;
    checked_entries?: number;
    head_hash?: string;
    broken_at_id?: number | null;
    reason?: string;
    error?: string;
}


