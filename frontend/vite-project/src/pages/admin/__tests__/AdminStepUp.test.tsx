import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import StepUpModal from '../../../elements/stepUpModal/StepUpModal';
import { buildOidcStepUpUrl } from '../../../utils/stepUpReauth';
import AdminCryptoTab from '../AdminCryptoTab';
import AdminUsersTab from '../AdminUsersTab';
import AdminSettingsTab from '../AdminSettingsTab';
import { adminService } from '../../../services/adminService';
import { authService } from '../../../services/authService';
import api from '../../../api/axios';
import type { AdminUserInfo, CryptoStatusResponse, SystemSettings, User } from '../../../types/auth';
import { expectNoAxeViolations } from '../../../testUtils/axeHelper';

const mockAddToast = vi.fn();
const mockConfirm = vi.fn();
const mockRefreshUser = vi.fn();
let mockCurrentUser: User;

vi.mock('../../../contexts/useToast', () => ({
    useToast: () => ({ addToast: mockAddToast }),
}));

vi.mock('../../../contexts/confirmContext', () => ({
    useConfirm: () => mockConfirm,
}));

vi.mock('../../../contexts/useAuth', () => ({
    useAuth: () => ({
        user: mockCurrentUser,
        loading: false,
        refreshUser: mockRefreshUser,
    }),
}));

vi.mock('../../../utils/wasmCrypto', () => ({
    wasmCrypto: {
        generatePQKeypair: vi.fn(),
    },
}));

function makeAdminUser(overrides: Partial<User> = {}): User {
    return {
        id: 1,
        username: 'rootadmin',
        email: 'admin@example.com',
        role: 'admin',
        is_active: true,
        storage_limit: 50 * 1024 * 1024 * 1024,
        totp_enabled: true,
        has_local_password: true,
        created_at: '2026-01-01T00:00:00Z',
        ...overrides,
    };
}

function makeCryptoStatus(overrides: Partial<CryptoStatusResponse> = {}): CryptoStatusResponse {
    return {
        at_rest_cipher: 'AES-256-GCM (0X40V2)',
        tls_pqc_group: 'TLS 1.3 X25519MLKEM768',
        hybrid_kem: 'X25519 + ML-KEM-768',
        active_kek_id: 2,
        total_kek_versions: 2,
        kek_versions: [
            {
                kek_id: 2,
                is_active: true,
                created_at: '2026-06-01T00:00:00Z',
                rotated_at: null,
            },
        ],
        pq_recovery_configured: true,
        pq_recovery_public_key: '0x40_pqpub_existingkey123',
        pq_recovery_fingerprint: 'fp-existing-123',
        manifest_exists: true,
        manifest_size: 4096,
        manifest_updated_at: '2026-12-01T00:00:00Z',
        ...overrides,
    };
}

function makeTargetUser(overrides: Partial<AdminUserInfo> = {}): AdminUserInfo {
    return {
        id: 42,
        username: 'bob',
        email: 'bob@example.com',
        role: 'user',
        is_active: true,
        storage_limit: 0,
        effective_limit: 10 * 1024 * 1024 * 1024,
        used_bytes: 1024 * 1024,
        file_count: 3,
        totp_enabled: false,
        created_at: '2026-01-01T00:00:00Z',
        ...overrides,
    };
}

function makeSettings(overrides: Partial<SystemSettings> = {}): SystemSettings {
    return {
        disable_registration: false,
        default_storage_limit: 10 * 1024 * 1024 * 1024,
        max_upload_size: 5 * 1024 * 1024 * 1024,
        trash_retention_days: 30,
        max_versions_per_file: 10,
        instance_name: '0x40 Cloud',
        instance_tagline: 'Encrypted storage',
        webhook_url: '',
        webhook_secret_configured: false,
        ntfy_url: '',
        ntfy_topic: '',
        telegram_bot_configured: false,
        telegram_chat_id: '',
        ...overrides,
    };
}

describe('StepUpModal & Admin / Crypto-Admin step-up re-authentication', () => {
    beforeEach(() => {
        mockCurrentUser = makeAdminUser();
        mockAddToast.mockReset();
        mockConfirm.mockReset().mockResolvedValue(true);
        mockRefreshUser.mockReset().mockResolvedValue(undefined);
    });

    afterEach(() => {
        cleanup();
        vi.restoreAllMocks();
        vi.clearAllMocks();
    });

    it('StepUpModal collects password + 2FA, displays inline errors on failure, dynamically prompts 2FA on requires_2fa, and passes axe', async () => {
        const user = userEvent.setup();
        const onRequires2FA = vi.fn();
        const onConfirm = vi
            .fn()
            .mockRejectedValueOnce({
                response: {
                    status: 403,
                    data: { error: '2FA code is required', requires_2fa: true },
                },
            })
            .mockResolvedValueOnce(undefined);

        const { container } = render(
            <main>
                <StepUpModal
                    isOpen={true}
                    title="Confirm Sensitive Action"
                    description="Re-enter your credentials to proceed."
                    confirmLabel="Apply"
                    danger={true}
                    hasLocalPassword={true}
                    totpEnabled={false}
                    onConfirm={onConfirm}
                    onCancel={vi.fn()}
                    onRequires2FA={onRequires2FA}
                />
            </main>
        );

        await expectNoAxeViolations(container);

        expect(screen.queryByLabelText('2FA Authenticator or Backup Code')).not.toBeInTheDocument();
        await user.type(screen.getByLabelText('Current Password'), 'AdminPass!2026');
        await user.click(screen.getByRole('button', { name: 'Apply' }));

        expect(await screen.findByRole('alert')).toHaveTextContent('2FA code is required');
        expect(onRequires2FA).toHaveBeenCalledTimes(1);

        // Backend signaled requires_2fa: true -> 2FA field must now appear while modal stays open
        const totpField = screen.getByLabelText('2FA Authenticator or Backup Code');
        await user.type(totpField, ' 987654 ');
        await user.click(screen.getByRole('button', { name: 'Apply' }));

        await waitFor(() => {
            expect(onConfirm).toHaveBeenLastCalledWith({
                current_password: 'AdminPass!2026',
                totp_code: '987654',
            });
        });
    });

    it('StepUpModal shows recent SSO sign-in note for passwordless accounts (hasLocalPassword=false) and submits empty password', async () => {
        const user = userEvent.setup();
        const onConfirm = vi.fn().mockResolvedValue(undefined);

        render(
            <StepUpModal
                isOpen={true}
                title="Confirm Action"
                description="SSO step-up verification."
                confirmLabel="Proceed"
                hasLocalPassword={false}
                totpEnabled={false}
                onConfirm={onConfirm}
                onCancel={vi.fn()}
            />
        );

        expect(screen.queryByLabelText('Current Password')).not.toBeInTheDocument();
        expect(screen.getByRole('note')).toHaveTextContent(/recent SSO sign-in within the last 10 minutes/i);

        await user.click(screen.getByRole('button', { name: 'Proceed' }));

        await waitFor(() => {
            expect(onConfirm).toHaveBeenCalledWith({});
        });
    });

    it('StepUpModal renders Sign in again via SSO CTA to /api/auth/oidc/login?step_up=1 when passwordless SSO hits 403 requires_reauth with oidc_enabled=true and keeps focus trap active mid-submit', async () => {
        const user = userEvent.setup();
        vi.spyOn(authService, 'getAuthProviders').mockResolvedValue({
            passkeys_enabled: true,
            oidc_enabled: true,
            forward_auth_enabled: false,
        });
        let rejectPending!: (err: unknown) => void;
        const onConfirm = vi.fn().mockImplementationOnce(
            () =>
                new Promise<void>((_resolve, reject) => {
                    rejectPending = reject;
                })
        );
        const onCancel = vi.fn();

        const { container } = render(
            <main>
                <button type="button">Outside Background Button</button>
                <StepUpModal
                    isOpen={true}
                    title="Confirm Sensitive Action"
                    description="SSO step-up verification."
                    confirmLabel="Proceed"
                    hasLocalPassword={false}
                    totpEnabled={false}
                    onConfirm={onConfirm}
                    onCancel={onCancel}
                />
            </main>
        );

        const outsideBtn = screen.getByRole('button', { name: 'Outside Background Button' });
        await user.click(screen.getByRole('button', { name: 'Proceed' }));

        // Mid-submit: Escape must be blocked while Tab focus must stay trapped inside modal
        await waitFor(() => {
            expect(screen.getByRole('button', { name: 'Verifying...' })).toBeDisabled();
        });
        await user.keyboard('{Escape}');
        expect(onCancel).not.toHaveBeenCalled();
        await user.keyboard('{Tab}');
        expect(outsideBtn).not.toHaveFocus();

        // Reject with 403 requires_reauth: true
        rejectPending({
            response: {
                status: 403,
                data: {
                    error: 'Recent SSO sign-in required within the last 10 minutes.',
                    requires_reauth: true,
                },
            },
        });

        expect(await screen.findByRole('alert')).toHaveTextContent(
            /Recent SSO sign-in required within the last 10 minutes/i
        );
        const reauthLink = await screen.findByRole('link', { name: 'Sign in again via SSO' });
        expect(reauthLink).toHaveAttribute('href', '/api/auth/oidc/login?step_up=1');

        await expectNoAxeViolations(container);
    });

    it('StepUpModal hides /api/auth/oidc/login?step_up=1 and renders ForwardAuth guidance when oidc_enabled is false', async () => {
        const user = userEvent.setup();
        vi.spyOn(authService, 'getAuthProviders').mockResolvedValue({
            passkeys_enabled: true,
            oidc_enabled: false,
            forward_auth_enabled: true,
        });
        const onConfirm = vi.fn().mockRejectedValueOnce({
            response: {
                status: 403,
                data: {
                    error: 'fresh SSO sign-in required within the last 10 minutes',
                    requires_reauth: true,
                },
            },
        });

        const { container } = render(
            <main>
                <StepUpModal
                    isOpen={true}
                    title="Confirm Sensitive Action"
                    description="ForwardAuth step-up verification."
                    confirmLabel="Proceed"
                    hasLocalPassword={false}
                    totpEnabled={false}
                    onConfirm={onConfirm}
                    onCancel={vi.fn()}
                />
            </main>
        );

        await user.click(screen.getByRole('button', { name: 'Proceed' }));

        const alert = await screen.findByRole('alert');
        expect(alert).toHaveTextContent(/fresh SSO sign-in required within the last 10 minutes/i);
        await waitFor(() => {
            expect(alert).toHaveTextContent(/header-only ForwardAuth/i);
        });
        expect(alert).toHaveTextContent(/15-minute step-up unlock in Admin → Users/i);
        expect(screen.queryByRole('link', { name: /Sign in again via SSO/i })).not.toBeInTheDocument();
        expect(container.querySelector('a[href*="/auth/oidc/login"]')).toBeNull();

        await expectNoAxeViolations(container);
    });

    it('StepUpModal offers Verify with Passkey for passwordless users with enrolled passkeys and buildOidcStepUpUrl preserves safe return_to', async () => {
        const user = userEvent.setup();
        vi.spyOn(authService, 'getAuthProviders').mockResolvedValue({
            passkeys_enabled: true,
            oidc_enabled: false,
            forward_auth_enabled: true,
        });
        vi.spyOn(authService, 'listPasskeys').mockResolvedValue([
            { id: 'pk-1', name: 'Touch ID', created_at: '2026-12-01T00:00:00Z' },
        ]);
        const pkSpy = vi.spyOn(authService, 'verifyStepUpWithPasskey').mockResolvedValue(undefined);
        const onConfirm = vi
            .fn()
            .mockRejectedValueOnce({
                response: {
                    status: 403,
                    data: {
                        error: 'fresh SSO sign-in required within the last 10 minutes',
                        requires_reauth: true,
                    },
                },
            })
            .mockResolvedValueOnce(undefined);

        render(
            <StepUpModal
                isOpen={true}
                title="Confirm Sensitive Action"
                description="ForwardAuth passkey fallback."
                confirmLabel="Proceed"
                hasLocalPassword={false}
                totpEnabled={false}
                onConfirm={onConfirm}
                onCancel={vi.fn()}
            />
        );

        await user.click(screen.getByRole('button', { name: 'Proceed' }));
        const pkBtn = await screen.findByRole('button', { name: 'Verify with Passkey' });
        await user.click(pkBtn);

        await waitFor(() => {
            expect(pkSpy).toHaveBeenCalledTimes(1);
            expect(onConfirm).toHaveBeenCalledTimes(2);
        });

        expect(buildOidcStepUpUrl('/settings?tab=security')).toBe(
            '/api/auth/oidc/login?step_up=1&return_to=%2Fsettings%3Ftab%3Dsecurity'
        );
        expect(buildOidcStepUpUrl('https://evil.com')).toBe('/api/auth/oidc/login?step_up=1');
    });

    it('AdminCryptoTab requires step-up modal for Rotate KEK, Save PQ Key, and Sync Manifest with JSON body credentials', async () => {
        const user = userEvent.setup();
        const status = makeCryptoStatus();

        vi.spyOn(adminService, 'getCryptoStatus').mockResolvedValue(status);
        const rotateSpy = vi
            .spyOn(adminService, 'rotateKEK')
            .mockResolvedValue({ active_kek_id: 3, created_at: '2026-12-14T18:00:00Z' });
        const setKeySpy = vi
            .spyOn(adminService, 'setPQRecoveryPublicKey')
            .mockResolvedValue({ ...status, pq_recovery_public_key: '0x40_pqpub_newkey456' });
        const syncSpy = vi.spyOn(adminService, 'syncManifest').mockResolvedValue({
            object_key: '_0x40/manifest.enc',
            size: 5120,
            files_count: 10,
            versions_count: 2,
            keks_count: 3,
            fingerprint: 'fp-existing-123',
            synced_at: '2026-12-14T18:00:00Z',
        });

        render(<AdminCryptoTab onCopy={vi.fn().mockResolvedValue(undefined)} onStatsRefresh={vi.fn()} />);

        // 1. Rotate File KEK
        await user.click(await screen.findByRole('button', { name: /Rotate File KEK/i }));
        expect(rotateSpy).not.toHaveBeenCalled();

        await user.type(screen.getByLabelText('Current Password'), 'AdminPass!2026');
        await user.type(screen.getByLabelText('2FA Authenticator or Backup Code'), '111222');
        await user.click(screen.getByRole('button', { name: 'Rotate KEK' }));

        await waitFor(() => {
            expect(rotateSpy).toHaveBeenCalledWith({
                current_password: 'AdminPass!2026',
                totp_code: '111222',
            });
        });

        // 2. Save PQ Public Key
        const keyInput = screen.getByLabelText(/Offline PQ Public Key/i);
        await user.clear(keyInput);
        await user.type(keyInput, '0x40_pqpub_newkey456');
        await user.click(screen.getByRole('button', { name: 'Save Key' }));
        expect(setKeySpy).not.toHaveBeenCalled();

        const keyDialog = await screen.findByRole('dialog', { name: 'Save PQ Recovery Public Key' });
        expect(keyDialog).toBeInTheDocument();
        await user.type(screen.getByLabelText('Current Password'), 'AdminPass!2026');
        await user.type(screen.getByLabelText('2FA Authenticator or Backup Code'), '333444');
        const modalButtons = screen.getAllByRole('button', { name: 'Save Key' });
        await user.click(modalButtons[modalButtons.length - 1]);

        await waitFor(() => {
            expect(setKeySpy).toHaveBeenCalledWith('0x40_pqpub_newkey456', {
                current_password: 'AdminPass!2026',
                totp_code: '333444',
            });
        });

        // 3. Sync Manifest
        await user.click(screen.getByRole('button', { name: 'Sync Manifest' }));
        expect(syncSpy).not.toHaveBeenCalled();

        expect(await screen.findByRole('dialog', { name: 'Sync Encrypted Recovery Manifest' })).toBeInTheDocument();
        await user.type(screen.getByLabelText('Current Password'), 'AdminPass!2026');
        await user.type(screen.getByLabelText('2FA Authenticator or Backup Code'), '555666');
        const syncButtons = screen.getAllByRole('button', { name: 'Sync Manifest' });
        await user.click(syncButtons[syncButtons.length - 1]);

        await waitFor(() => {
            expect(syncSpy).toHaveBeenCalledWith({
                current_password: 'AdminPass!2026',
                totp_code: '555666',
            });
        });
    });

    it('AdminUsersTab requires step-up modal for role update & user deletion (POST /admin/users/:id/delete)', async () => {
        const user = userEvent.setup();
        const bob = makeTargetUser();
        const selfPasswordlessAdmin = makeTargetUser({
            id: 1,
            username: 'rootadmin',
            email: 'admin@example.com',
            role: 'admin',
            has_local_password: false,
        });
        const otherPasswordless = makeTargetUser({
            id: 43,
            username: 'sso.carol',
            email: 'carol@example.com',
            has_local_password: false,
        });
        const onUsersChange = vi.fn();
        const onStatsRefresh = vi.fn().mockResolvedValue(undefined);

        const patchSpy = vi.spyOn(api, 'patch').mockResolvedValue({ data: { ...bob, role: 'admin' } });
        const postSpy = vi.spyOn(api, 'post').mockResolvedValue({ data: { message: 'deleted' } });

        render(
            <AdminUsersTab
                users={[selfPasswordlessAdmin, bob, otherPasswordless]}
                currentUserId={1}
                onUsersChange={onUsersChange}
                onStatsRefresh={onStatsRefresh}
            />
        );

        // Self row never exposes Unlock Step-Up even when has_local_password === false,
        // preventing passwordless admins from self-extending their unlock window.
        expect(screen.getAllByRole('button', { name: 'Unlock Step-Up' })).toHaveLength(1);

        // 1. Change role -> PATCH /admin/users/42 with step-up body
        await user.selectOptions(screen.getByLabelText('Role for bob'), 'admin');
        expect(patchSpy).not.toHaveBeenCalled();

        await user.type(screen.getByLabelText('Current Password'), 'AdminPass!2026');
        await user.type(screen.getByLabelText('2FA Authenticator or Backup Code'), '222333');
        await user.click(screen.getByRole('button', { name: 'Update Role' }));

        await waitFor(() => {
            expect(patchSpy).toHaveBeenCalledWith('/admin/users/42', {
                role: 'admin',
                current_password: 'AdminPass!2026',
                totp_code: '222333',
            });
        });

        // 2. Delete user -> POST /admin/users/42/delete with step-up JSON body (no DELETE header)
        await user.click(screen.getAllByRole('button', { name: 'Delete' })[0]);
        expect(postSpy).not.toHaveBeenCalled();

        await user.type(screen.getByLabelText('Current Password'), 'AdminPass!2026');
        await user.type(screen.getByLabelText('2FA Authenticator or Backup Code'), '444555');
        await user.click(screen.getByRole('button', { name: 'Delete User' }));

        await waitFor(() => {
            expect(postSpy).toHaveBeenCalledWith('/admin/users/42/delete', {
                current_password: 'AdminPass!2026',
                totp_code: '444555',
            });
        });
    });

    it('AdminSettingsTab requires step-up modal before calling PATCH /admin/settings with JSON credentials', async () => {
        const user = userEvent.setup();
        const initialSettings = makeSettings();
        const onSettingsUpdated = vi.fn();
        const onUsersRefresh = vi.fn().mockResolvedValue(undefined);

        const patchSpy = vi.spyOn(api, 'patch').mockResolvedValue({
            data: { ...initialSettings, instance_name: 'Vault Corp' },
        });

        render(
            <AdminSettingsTab
                settings={initialSettings}
                onSettingsUpdated={onSettingsUpdated}
                onUsersRefresh={onUsersRefresh}
            />
        );

        const nameInput = screen.getByLabelText('Instance Name');
        await user.clear(nameInput);
        await user.type(nameInput, 'Vault Corp');
        await user.click(screen.getByRole('button', { name: 'Save Settings' }));

        expect(patchSpy).not.toHaveBeenCalled();
        expect(await screen.findByRole('dialog', { name: 'Save Cloud Settings' })).toBeInTheDocument();

        await user.type(screen.getByLabelText('Current Password'), 'AdminPass!2026');
        await user.type(screen.getByLabelText('2FA Authenticator or Backup Code'), '777888');
        const saveButtons = screen.getAllByRole('button', { name: 'Save Settings' });
        await user.click(saveButtons[saveButtons.length - 1]);

        await waitFor(() => {
            expect(patchSpy).toHaveBeenCalledWith(
                '/admin/settings',
                expect.objectContaining({
                    instance_name: 'Vault Corp',
                    current_password: 'AdminPass!2026',
                    totp_code: '777888',
                })
            );
        });
        expect(onSettingsUpdated).toHaveBeenCalled();
    });

    it('AdminCryptoTab runs Dry Run janitor immediately without step-up, requires StepUpModal for live Run Janitor, and shows insecure-context alert when window.isSecureContext is false', async () => {
        const user = userEvent.setup();
        const status = makeCryptoStatus();
        const onStatsRefresh = vi.fn();

        vi.spyOn(adminService, 'getCryptoStatus').mockResolvedValue(status);
        const janitorSpy = vi
            .spyOn(adminService, 'runJanitor')
            .mockResolvedValueOnce({
                dry_run: true,
                trashed_purged: 0,
                orphans_found: 2,
                orphans_deleted: 0,
                bytes_reclaimed: 0,
                expired_shares_deleted: 1,
                expired_tokens_deleted: 0,
                expired_sessions_deleted: 0,
                duration_ms: 14,
                ran_at: '2026-12-14T19:00:00Z',
            })
            .mockResolvedValueOnce({
                dry_run: false,
                trashed_purged: 1,
                orphans_found: 2,
                orphans_deleted: 2,
                bytes_reclaimed: 4096,
                expired_shares_deleted: 1,
                expired_tokens_deleted: 0,
                expired_sessions_deleted: 0,
                duration_ms: 21,
                ran_at: '2026-12-14T19:01:00Z',
            });

        const originalSecureContext = window.isSecureContext;
        Object.defineProperty(window, 'isSecureContext', {
            value: false,
            configurable: true,
        });

        try {
            const { container } = render(
                <main>
                    <AdminCryptoTab
                        onCopy={vi.fn().mockResolvedValue(undefined)}
                        onStatsRefresh={onStatsRefresh}
                    />
                </main>
            );

            // Insecure HTTP context alert is surfaced inside PQ Disaster Recovery
            const alert = await screen.findByRole('alert');
            expect(alert).toHaveTextContent(/Insecure HTTP connection detected/i);
            expect(alert).toHaveTextContent(/0x40 keygen/i);

            // Dry Run executes immediately with no step-up modal
            await user.click(screen.getByRole('button', { name: 'Dry Run' }));
            await waitFor(() => {
                expect(janitorSpy).toHaveBeenCalledWith(true);
            });
            expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
            expect(onStatsRefresh).not.toHaveBeenCalled();

            // Live Run Janitor opens StepUpModal and passes credentials on confirm
            await user.click(screen.getByRole('button', { name: 'Run Janitor' }));
            expect(janitorSpy).toHaveBeenCalledTimes(1);

            const stepUpDialog = await screen.findByRole('dialog', { name: 'Run Storage Janitor' });
            expect(stepUpDialog).toBeInTheDocument();
            await user.type(screen.getByLabelText('Current Password'), 'AdminPass!2026');
            await user.type(screen.getByLabelText('2FA Authenticator or Backup Code'), '654321');

            const runButtons = screen.getAllByRole('button', { name: 'Run Janitor' });
            await user.click(runButtons[runButtons.length - 1]);

            await waitFor(() => {
                expect(janitorSpy).toHaveBeenLastCalledWith(false, {
                    current_password: 'AdminPass!2026',
                    totp_code: '654321',
                });
            });
            expect(onStatsRefresh).toHaveBeenCalledTimes(1);

            await expectNoAxeViolations(container);
        } finally {
            Object.defineProperty(window, 'isSecureContext', {
                value: originalSecureContext,
                configurable: true,
            });
        }
    });

    it('AdminCryptoTab Rotate File KEK toast respects res.manifest_synced true and warns when false with PQ recovery configured', async () => {
        const user = userEvent.setup();
        const status = makeCryptoStatus({ pq_recovery_configured: true });
        vi.spyOn(adminService, 'getCryptoStatus').mockResolvedValue(status);
        vi.spyOn(adminService, 'rotateKEK')
            .mockResolvedValueOnce({
                active_kek_id: 3,
                created_at: '2026-12-24T18:00:00Z',
                manifest_synced: true,
            })
            .mockResolvedValueOnce({
                active_kek_id: 4,
                created_at: '2026-12-24T18:05:00Z',
                manifest_synced: false,
            });

        render(
            <AdminCryptoTab onCopy={vi.fn().mockResolvedValue(undefined)} onStatsRefresh={vi.fn()} />
        );

        // 1. manifest_synced: true -> success toast mentioning PQ recovery manifest synced
        await user.click(await screen.findByRole('button', { name: /Rotate File KEK/i }));
        await user.type(screen.getByLabelText('Current Password'), 'AdminPass!2026');
        await user.type(screen.getByLabelText('2FA Authenticator or Backup Code'), '111222');
        await user.click(screen.getByRole('button', { name: 'Rotate KEK' }));

        await waitFor(() => {
            expect(mockAddToast).toHaveBeenCalledWith(
                expect.stringMatching(/epoch #3.*PQ recovery manifest/i),
                'success'
            );
        });

        // 2. manifest_synced: false with PQ recovery configured -> warning toast mentioning Sync Manifest
        await user.click(screen.getByRole('button', { name: /Rotate File KEK/i }));
        await user.type(screen.getByLabelText('Current Password'), 'AdminPass!2026');
        await user.type(screen.getByLabelText('2FA Authenticator or Backup Code'), '333444');
        await user.click(screen.getByRole('button', { name: 'Rotate KEK' }));

        await waitFor(() => {
            expect(mockAddToast).toHaveBeenCalledWith(
                expect.stringMatching(/epoch #4.*Sync Manifest/i),
                'warning'
            );
        });
    });
});
