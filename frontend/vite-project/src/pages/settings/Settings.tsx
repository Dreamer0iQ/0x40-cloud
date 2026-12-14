import { useCallback, useEffect, useState } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import ToolBar from '../../elements/toolBar/toolbar';
import SearchBar from '../../elements/searchBar/searchbar';
import FullPageLoader from '../../elements/FullPageLoader/FullPageLoader';
import { authService } from '../../services/authService';
import { fileService } from '../../services/fileService';
import type {
    SessionInfo,
    Setup2FAResponse,
    TokenScope,
    PersonalAccessToken,
    CreateTokenResponse,
    PasskeyInfo,
} from '../../types/auth';
import { formatWebAuthnError, isWebAuthnSupported } from '../../utils/webauthn';
import { posixShellQuote } from '../../utils/shellQuote';
import { useToast } from '../../contexts/useToast';
import { useConfirm } from '../../contexts/confirmContext';
import { useAuth } from '../../contexts/useAuth';
import styles from './settings.module.scss';

type SettingsTab = 'profile' | '2fa' | 'sessions' | 'api';
type QuickStartTab = 'macos' | 'windows' | 'rclone' | 'cli';

const TOKEN_SCOPES: { scope: TokenScope; description: string }[] = [
    { scope: 'files:read', description: 'List and download files' },
    { scope: 'files:write', description: 'Upload, edit, and delete files (includes read)' },
    { scope: 'shares:write', description: 'Create and manage share links' },
    { scope: 'dav:read', description: 'Read-only WebDAV mount access' },
    { scope: 'dav:write', description: 'Read & write WebDAV access (includes read)' },
];

const TOKEN_SCOPE_PRESETS: { id: string; label: string; scopes: TokenScope[] }[] = [
    {
        id: 'cli-webdav',
        label: 'CLI + WebDAV',
        scopes: ['files:read', 'files:write', 'dav:read', 'dav:write', 'shares:write'],
    },
    {
        id: 'cli-only',
        label: 'CLI Only',
        scopes: ['files:read', 'files:write', 'shares:write'],
    },
    {
        id: 'webdav-only',
        label: 'WebDAV Only',
        scopes: ['dav:read', 'dav:write'],
    },
    {
        id: 'read-only',
        label: 'Read-Only',
        scopes: ['files:read', 'dav:read'],
    },
];

const EXPIRATION_OPTIONS: { value: number; label: string }[] = [
    { value: 30, label: '30 days' },
    { value: 90, label: '90 days' },
    { value: 365, label: '1 year' },
    { value: 0, label: 'Never' },
];

function parseUserAgent(ua: string): { browser: string; os: string } {
    const s = ua || '';
    let browser = 'Unknown Browser';
    if (s.includes('Edg/')) browser = 'Edge';
    else if (s.includes('OPR/') || s.includes('Opera')) browser = 'Opera';
    else if (s.includes('Firefox/')) browser = 'Firefox';
    else if (s.includes('Chrome/') && !s.includes('Edg/')) browser = 'Chrome';
    else if (s.includes('Safari/') && !s.includes('Chrome/')) browser = 'Safari';
    else if (s.includes('curl/')) browser = 'cURL';

    let os = 'Unknown OS';
    if (s.includes('Windows')) os = 'Windows';
    else if (s.includes('iPhone') || s.includes('iPad')) os = 'iOS';
    else if (s.includes('Android')) os = 'Android';
    else if (s.includes('Mac OS X') || s.includes('Macintosh')) os = 'macOS';
    else if (s.includes('Linux')) os = 'Linux';

    return { browser, os };
}

function formatRelativeTime(dateStr: string): string {
    const d = new Date(dateStr);
    const diffMs = Date.now() - d.getTime();
    const mins = Math.floor(diffMs / 60000);
    if (mins < 1) return 'Just now';
    if (mins < 60) return `${mins}m ago`;
    const hours = Math.floor(mins / 60);
    if (hours < 24) return `${hours}h ago`;
    const days = Math.floor(hours / 24);
    if (days < 7) return `${days}d ago`;
    return d.toLocaleDateString();
}

export default function Settings() {
    const [activeTab, setActiveTab] = useState<SettingsTab>('profile');
    const { user, loading, refreshUser } = useAuth();
    const { addToast } = useToast();
    const confirm = useConfirm();

    // Change Password state
    const [currentPassword, setCurrentPassword] = useState('');
    const [newPassword, setNewPassword] = useState('');
    const [confirmPassword, setConfirmPassword] = useState('');
    const [revokeOtherDevices, setRevokeOtherDevices] = useState(true);
    const [changingPassword, setChangingPassword] = useState(false);

    // 2FA state
    const [setupData, setSetupData] = useState<Setup2FAResponse | null>(null);
    const [verifyCode, setVerifyCode] = useState('');
    const [backupCodes, setBackupCodes] = useState<string[] | null>(null);
    const [twoFaLoading, setTwoFaLoading] = useState(false);
    const [disablePassword, setDisablePassword] = useState('');
    const [disableCode, setDisableCode] = useState('');

    // Passkeys (WebAuthn) state
    const [passkeys, setPasskeys] = useState<PasskeyInfo[]>([]);
    const [passkeysLoading, setPasskeysLoading] = useState(false);
    const [passkeyName, setPasskeyName] = useState('');
    const [addingPasskey, setAddingPasskey] = useState(false);
    const [revokingPasskeyId, setRevokingPasskeyId] = useState<string | number | null>(null);

    // Sessions state
    const [sessions, setSessions] = useState<SessionInfo[]>([]);
    const [sessionsLoading, setSessionsLoading] = useState(false);
    const [revokingId, setRevokingId] = useState<string | null>(null);

    // API Tokens & WebDAV state
    const [tokens, setTokens] = useState<PersonalAccessToken[]>([]);
    const [tokensLoading, setTokensLoading] = useState(false);
    const [tokenName, setTokenName] = useState('');
    const [selectedScopes, setSelectedScopes] = useState<TokenScope[]>([
        'files:read',
        'files:write',
        'dav:read',
        'dav:write',
        'shares:write',
    ]);
    const [expiresInDays, setExpiresInDays] = useState<number>(90);
    const [creatingToken, setCreatingToken] = useState(false);
    const [createdToken, setCreatedToken] = useState<CreateTokenResponse | null>(null);
    const [revokingTokenId, setRevokingTokenId] = useState<string | null>(null);
    const [quickStartTab, setQuickStartTab] = useState<QuickStartTab>('macos');

    const loadPasskeys = useCallback(async () => {
        try {
            setPasskeysLoading(true);
            const list = await authService.listPasskeys();
            setPasskeys(list);
        } catch (err) {
            console.error('Failed to load passkeys:', err);
        } finally {
            setPasskeysLoading(false);
        }
    }, []);

    const loadSessions = useCallback(async () => {
        try {
            setSessionsLoading(true);
            const list = await authService.getSessions();
            setSessions(list);
        } catch (err) {
            console.error('Failed to load sessions:', err);
            addToast('Failed to load active sessions', 'error');
        } finally {
            setSessionsLoading(false);
        }
    }, [addToast]);

    const loadTokens = useCallback(async () => {
        try {
            setTokensLoading(true);
            const list = await authService.listTokens();
            setTokens(list);
        } catch (err) {
            console.error('Failed to load API tokens:', err);
            addToast('Failed to load personal access tokens', 'error');
        } finally {
            setTokensLoading(false);
        }
    }, [addToast]);

    useEffect(() => {
        if (activeTab !== 'profile') {
            setCurrentPassword('');
            setNewPassword('');
            setConfirmPassword('');
        }
        if (activeTab !== '2fa') {
            setSetupData(null);
            setVerifyCode('');
            setBackupCodes(null);
            setDisablePassword('');
            setDisableCode('');
        }
        if (activeTab !== 'api') {
            setCreatedToken(null);
        }

        if (activeTab === '2fa') {
            void loadPasskeys();
        } else if (activeTab === 'sessions') {
            void loadSessions();
        } else if (activeTab === 'api') {
            void loadTokens();
        }
    }, [activeTab, loadPasskeys, loadSessions, loadTokens]);

    const copyText = async (text: string, label: string) => {
        try {
            if (navigator.clipboard && navigator.clipboard.writeText) {
                await navigator.clipboard.writeText(text);
            } else {
                const ta = document.createElement('textarea');
                ta.value = text;
                ta.style.position = 'fixed';
                ta.style.left = '-9999px';
                document.body.appendChild(ta);
                ta.select();
                document.execCommand('copy');
                document.body.removeChild(ta);
            }
            addToast(`${label} copied`, 'success');
        } catch {
            addToast('Failed to copy', 'error');
        }
    };

    const handleChangePassword = async (e: React.FormEvent) => {
        e.preventDefault();
        if (newPassword !== confirmPassword) {
            addToast('New passwords do not match', 'error');
            return;
        }
        if (newPassword.length < 8) {
            addToast('New password must be at least 8 characters', 'error');
            return;
        }

        try {
            setChangingPassword(true);
            await authService.changePassword(currentPassword, newPassword, revokeOtherDevices);
            setCurrentPassword('');
            setNewPassword('');
            setConfirmPassword('');
            addToast('Password updated successfully', 'success');
        } catch (err: unknown) {
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Failed to change password';
            addToast(msg, 'error');
        } finally {
            setChangingPassword(false);
        }
    };

    const handleStart2FA = async () => {
        try {
            setTwoFaLoading(true);
            const data = await authService.setup2FA();
            setSetupData(data);
            setVerifyCode('');
            setBackupCodes(null);
        } catch (err: unknown) {
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Failed to initialize 2FA setup';
            addToast(msg, 'error');
        } finally {
            setTwoFaLoading(false);
        }
    };

    const handleVerify2FA = async (e: React.FormEvent) => {
        e.preventDefault();
        if (!verifyCode.trim()) return;
        try {
            setTwoFaLoading(true);
            const res = await authService.verify2FA(verifyCode.trim());
            setBackupCodes(res.backup_codes || []);
            setSetupData(null);
            setVerifyCode('');
            await refreshUser();
            addToast('Two-factor authentication enabled', 'success');
        } catch (err: unknown) {
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Invalid verification code';
            addToast(msg, 'error');
        } finally {
            setTwoFaLoading(false);
        }
    };

    const handleDisable2FA = async (e: React.FormEvent) => {
        e.preventDefault();
        if (!disablePassword || !disableCode.trim()) return;
        try {
            setTwoFaLoading(true);
            await authService.disable2FA(disablePassword, disableCode.trim());
            setDisablePassword('');
            setDisableCode('');
            setBackupCodes(null);
            await refreshUser();
            addToast('Two-factor authentication disabled', 'success');
        } catch (err: unknown) {
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Failed to disable 2FA';
            addToast(msg, 'error');
        } finally {
            setTwoFaLoading(false);
        }
    };

    const handleRegisterPasskey = async (e: React.FormEvent) => {
        e.preventDefault();
        if (!isWebAuthnSupported()) {
            addToast('Passkeys require a WebAuthn-capable browser over HTTPS or localhost', 'warning');
            return;
        }
        try {
            setAddingPasskey(true);
            await authService.registerPasskey(passkeyName.trim() || 'Passkey');
            setPasskeyName('');
            await loadPasskeys();
            addToast('Passkey registered', 'success');
        } catch (err: unknown) {
            addToast(formatWebAuthnError(err, 'Failed to register passkey'), 'error');
        } finally {
            setAddingPasskey(false);
        }
    };

    const handleDeletePasskey = async (pk: PasskeyInfo) => {
        const confirmed = await confirm({
            title: 'Revoke Passkey',
            message: `Remove passkey "${pk.name}"? You will no longer be able to sign in with this authenticator.`,
            confirmLabel: 'Revoke Passkey',
            danger: true,
        });
        if (!confirmed) return;

        try {
            setRevokingPasskeyId(pk.id);
            await authService.deletePasskey(pk.id);
            setPasskeys((prev) => prev.filter((item) => item.id !== pk.id));
            addToast('Passkey revoked', 'success');
        } catch (err: unknown) {
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Failed to revoke passkey';
            addToast(msg, 'error');
        } finally {
            setRevokingPasskeyId(null);
        }
    };

    const handleRevokeSession = async (sessionId: string) => {
        try {
            setRevokingId(sessionId);
            await authService.revokeSession(sessionId);
            setSessions((prev) => prev.filter((s) => s.id !== sessionId));
            addToast('Session revoked', 'success');
        } catch (err) {
            console.error('Failed to revoke session:', err);
            addToast('Failed to revoke session', 'error');
        } finally {
            setRevokingId(null);
        }
    };

    const handleRevokeAllOther = async () => {
        const confirmed = await confirm({
            title: 'Revoke All Other Sessions',
            message: 'Log out all other active devices? Only your current session will remain signed in.',
            confirmLabel: 'Revoke All',
            danger: true,
        });
        if (!confirmed) return;

        try {
            setRevokingId('all');
            await authService.revokeOtherSessions();
            setSessions((prev) => prev.filter((s) => s.is_current));
            addToast('All other sessions revoked', 'success');
        } catch (err) {
            console.error('Failed to revoke other sessions:', err);
            addToast('Failed to revoke other sessions', 'error');
        } finally {
            setRevokingId(null);
        }
    };

    const toggleScope = (scope: TokenScope) => {
        setSelectedScopes((prev) =>
            prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]
        );
    };

    const isPresetActive = (presetScopes: TokenScope[]) =>
        selectedScopes.length === presetScopes.length &&
        presetScopes.every((scope) => selectedScopes.includes(scope));

    const handleCreateToken = async (e: React.FormEvent) => {
        e.preventDefault();
        const trimmedName = tokenName.trim();
        if (!trimmedName) {
            addToast('Please enter a token name', 'error');
            return;
        }
        if (selectedScopes.length === 0) {
            addToast('Select at least one scope', 'error');
            return;
        }

        try {
            setCreatingToken(true);
            const res = await authService.createToken({
                name: trimmedName,
                scopes: selectedScopes,
                ...(expiresInDays > 0 ? { expires_in_days: expiresInDays } : {}),
            });
            setCreatedToken(res);
            setTokens((prev) => [res.token, ...prev]);
            setTokenName('');
            setExpiresInDays(90);
            addToast('Personal Access Token created', 'success');
        } catch (err: unknown) {
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Failed to create token';
            addToast(msg, 'error');
        } finally {
            setCreatingToken(false);
        }
    };

    const handleRevokeToken = async (token: PersonalAccessToken) => {
        const confirmed = await confirm({
            title: 'Revoke Personal Access Token',
            message: `Revoke token "${token.name}"? Any apps, CLI sessions, or WebDAV mounts using it will immediately lose access.`,
            confirmLabel: 'Revoke Token',
            danger: true,
        });
        if (!confirmed) return;

        try {
            setRevokingTokenId(token.id);
            await authService.revokeToken(token.id);
            setTokens((prev) => prev.filter((t) => t.id !== token.id));
            if (createdToken?.token.id === token.id) {
                setCreatedToken(null);
            }
            addToast('Token revoked', 'success');
        } catch (err: unknown) {
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Failed to revoke token';
            addToast(msg, 'error');
        } finally {
            setRevokingTokenId(null);
        }
    };

    if (loading) {
        return (
            <div className={styles.wrapper}>
                <ToolBar>
                    <SearchBar />
                    <div className={styles.container}>
                        <FullPageLoader />
                    </div>
                </ToolBar>
            </div>
        );
    }

    const otherSessionsCount = sessions.filter((s) => !s.is_current).length;
    const origin = window.location.origin;
    const webdavUrl = `${origin}/dav/`;

    return (
        <div className={styles.wrapper}>
            <ToolBar>
                <SearchBar />
                <div className={styles.container}>
                    <header className={styles.pageHeader}>
                        <h1>Settings</h1>
                        <p>Manage your account security, two-factor authentication, active devices, and API / WebDAV access.</p>
                    </header>

                    <div className={styles.tabs} role="tablist" aria-label="Settings sections">
                        <button
                            type="button"
                            role="tab"
                            aria-selected={activeTab === 'profile'}
                            className={`${styles.tabBtn} ${activeTab === 'profile' ? styles.tabActive : ''}`}
                            onClick={() => setActiveTab('profile')}
                        >
                            Profile &amp; Password
                        </button>
                        <button
                            type="button"
                            role="tab"
                            aria-selected={activeTab === '2fa'}
                            className={`${styles.tabBtn} ${activeTab === '2fa' ? styles.tabActive : ''}`}
                            onClick={() => setActiveTab('2fa')}
                        >
                            Security &amp; 2FA
                            {user?.totp_enabled && <span className={`${styles.dot} ${styles.dotSuccess}`} />}
                        </button>
                        <button
                            type="button"
                            role="tab"
                            aria-selected={activeTab === 'sessions'}
                            className={`${styles.tabBtn} ${activeTab === 'sessions' ? styles.tabActive : ''}`}
                            onClick={() => setActiveTab('sessions')}
                        >
                            Active Sessions
                        </button>
                        <button
                            type="button"
                            role="tab"
                            aria-selected={activeTab === 'api'}
                            className={`${styles.tabBtn} ${activeTab === 'api' ? styles.tabActive : ''}`}
                            onClick={() => setActiveTab('api')}
                        >
                            API &amp; WebDAV
                        </button>
                    </div>

                    {activeTab === 'profile' && user && (
                        <div className={styles.stack}>
                            <section className={styles.card}>
                                <div className={styles.cardBody}>
                                    <div className={styles.profileRow}>
                                        <div className={styles.avatar}>
                                            {user.username.slice(0, 2).toUpperCase()}
                                        </div>
                                        <div className={styles.profileInfo}>
                                            <div className={styles.profileNameRow}>
                                                <h2>{user.username}</h2>
                                                <span className={styles.roleTag}>
                                                    {user.role === 'admin' ? 'Admin' : 'User'}
                                                </span>
                                                <span
                                                    className={`${styles.statusInline} ${!user.totp_enabled ? styles.statusMuted : ''}`}
                                                >
                                                    <span
                                                        className={`${styles.dot} ${user.totp_enabled ? styles.dotSuccess : styles.dotHollow}`}
                                                    />
                                                    {user.totp_enabled ? '2FA Enabled' : '2FA Off'}
                                                </span>
                                            </div>
                                            <div className={styles.profileEmail}>{user.email}</div>
                                            <div className={styles.profileMeta}>
                                                Member since {new Date(user.created_at).toLocaleDateString()} · Quota:{' '}
                                                {user.storage_limit > 0
                                                    ? fileService.formatFileSize(user.storage_limit)
                                                    : 'System default'}
                                            </div>
                                        </div>
                                    </div>
                                </div>
                            </section>

                            <section className={styles.card}>
                                <div className={styles.cardHeader}>
                                    <div>
                                        <h3 className={styles.cardTitle}>Change Password</h3>
                                        <p className={styles.cardDesc}>
                                            Use a strong password you don&apos;t reuse anywhere else.
                                        </p>
                                    </div>
                                </div>

                                <form onSubmit={handleChangePassword}>
                                    <div className={styles.cardBody}>
                                        <div className={styles.field}>
                                            <label htmlFor="cur-pw">Current Password</label>
                                            <input
                                                id="cur-pw"
                                                type="password"
                                                value={currentPassword}
                                                onChange={(e) => setCurrentPassword(e.target.value)}
                                                placeholder="••••••••"
                                                required
                                            />
                                        </div>

                                        <div className={styles.twoCol}>
                                            <div className={styles.field}>
                                                <label htmlFor="new-pw">New Password</label>
                                                <input
                                                    id="new-pw"
                                                    type="password"
                                                    value={newPassword}
                                                    onChange={(e) => setNewPassword(e.target.value)}
                                                    placeholder="Minimum 8 characters"
                                                    minLength={8}
                                                    required
                                                />
                                            </div>
                                            <div className={styles.field}>
                                                <label htmlFor="confirm-pw">Confirm New Password</label>
                                                <input
                                                    id="confirm-pw"
                                                    type="password"
                                                    value={confirmPassword}
                                                    onChange={(e) => setConfirmPassword(e.target.value)}
                                                    placeholder="••••••••"
                                                    minLength={8}
                                                    required
                                                />
                                            </div>
                                        </div>

                                        <label className={styles.checkboxRow}>
                                            <input
                                                type="checkbox"
                                                checked={revokeOtherDevices}
                                                onChange={(e) => setRevokeOtherDevices(e.target.checked)}
                                            />
                                            <span>Log out all other devices after changing password</span>
                                        </label>
                                    </div>

                                    <div className={styles.cardFooter}>
                                        <button type="submit" className={styles.primaryBtn} disabled={changingPassword}>
                                            {changingPassword ? 'Updating...' : 'Update Password'}
                                        </button>
                                    </div>
                                </form>
                            </section>
                        </div>
                    )}

                    {activeTab === '2fa' && user && (
                        <div className={styles.stack}>
                            {backupCodes && backupCodes.length > 0 ? (
                                <section className={styles.card}>
                                    <div className={styles.statusStrip}>
                                        <span className={`${styles.dot} ${styles.dotSuccess}`} />
                                        <span>Two-Factor Authentication is now enabled.</span>
                                    </div>
                                    <div className={styles.cardHeader}>
                                        <div>
                                            <h3 className={styles.cardTitle}>Save Your Backup Codes</h3>
                                            <p className={styles.cardDesc}>
                                                Store these one-time recovery codes in a safe place. Each code can be used once if you lose access to your authenticator app. You won&apos;t be able to view them again.
                                            </p>
                                        </div>
                                    </div>

                                    <div className={styles.cardBody}>
                                        <div className={styles.backupGrid}>
                                            {backupCodes.map((code) => (
                                                <code key={code} className={styles.backupCode}>{code}</code>
                                            ))}
                                        </div>
                                    </div>

                                    <div className={styles.cardFooter}>
                                        <button
                                            type="button"
                                            className={styles.secondaryBtn}
                                            onClick={() => copyText(backupCodes.join('\n'), 'Backup codes')}
                                        >
                                            Copy All Codes
                                        </button>
                                        <button
                                            type="button"
                                            className={styles.primaryBtn}
                                            onClick={() => setBackupCodes(null)}
                                        >
                                            I&apos;ve Saved Them
                                        </button>
                                    </div>
                                </section>
                            ) : !user.totp_enabled ? (
                                <section className={styles.card}>
                                    <div className={styles.cardHeader}>
                                        <div>
                                            <div className={styles.titleInline}>
                                                <h3 className={styles.cardTitle}>Two-Factor Authentication (TOTP)</h3>
                                                <span className={`${styles.statusInline} ${styles.statusMuted}`}>
                                                    <span className={`${styles.dot} ${styles.dotHollow}`} />
                                                    2FA Off
                                                </span>
                                            </div>
                                            <p className={styles.cardDesc}>
                                                Protect your 0x40 Cloud account with an authenticator app such as Google Authenticator, 1Password, Bitwarden, or Authy.
                                            </p>
                                        </div>
                                        {!setupData && (
                                            <button
                                                type="button"
                                                className={styles.primaryBtn}
                                                onClick={handleStart2FA}
                                                disabled={twoFaLoading}
                                            >
                                                {twoFaLoading ? 'Preparing...' : 'Enable 2FA'}
                                            </button>
                                        )}
                                    </div>

                                    {setupData && (
                                        <div className={styles.cardBody}>
                                            <div className={styles.wizardGrid}>
                                                <div className={styles.qrCol}>
                                                    <div className={styles.qrBox}>
                                                        <QRCodeSVG
                                                            value={setupData.otpauth_url}
                                                            size={172}
                                                            bgColor="#FFFFFF"
                                                            fgColor="#0A0A0A"
                                                            level="M"
                                                        />
                                                    </div>
                                                    <span className={styles.qrLabel}>Scan with your authenticator app</span>
                                                </div>

                                                <div className={styles.setupCol}>
                                                    <div className={styles.field}>
                                                        <label>Manual Setup Secret</label>
                                                        <div className={styles.secretRow}>
                                                            <code className={styles.secretCode}>{setupData.secret}</code>
                                                            <button
                                                                type="button"
                                                                className={styles.copyBtnSm}
                                                                onClick={() => copyText(setupData.secret, 'Secret key')}
                                                            >
                                                                Copy
                                                            </button>
                                                        </div>
                                                    </div>

                                                    <form className={styles.form} onSubmit={handleVerify2FA}>
                                                        <div className={styles.field}>
                                                            <label htmlFor="verify-totp">Enter 6-Digit Code</label>
                                                            <input
                                                                id="verify-totp"
                                                                type="text"
                                                                inputMode="numeric"
                                                                placeholder="000000"
                                                                value={verifyCode}
                                                                onChange={(e) => setVerifyCode(e.target.value)}
                                                                className={styles.codeInput}
                                                                autoFocus
                                                                required
                                                            />
                                                        </div>

                                                        <div className={styles.formActions}>
                                                            <button
                                                                type="button"
                                                                className={styles.secondaryBtn}
                                                                onClick={() => setSetupData(null)}
                                                                disabled={twoFaLoading}
                                                            >
                                                                Cancel
                                                            </button>
                                                            <button
                                                                type="submit"
                                                                className={styles.primaryBtn}
                                                                disabled={twoFaLoading}
                                                            >
                                                                {twoFaLoading ? 'Verifying...' : 'Verify & Enable'}
                                                            </button>
                                                        </div>
                                                    </form>
                                                </div>
                                            </div>
                                        </div>
                                    )}
                                </section>
                            ) : (
                                <section className={styles.card}>
                                    <div className={styles.statusStrip}>
                                        <span className={`${styles.dot} ${styles.dotSuccess}`} />
                                        <span>Two-Factor Authentication is currently enabled on your account.</span>
                                    </div>
                                    <div className={styles.cardHeader}>
                                        <div>
                                            <h3 className={styles.cardTitle}>Disable Two-Factor Authentication</h3>
                                            <p className={styles.cardDesc}>
                                                To turn off 2FA, confirm your account password and enter a current 6-digit authenticator code (or a backup code).
                                            </p>
                                        </div>
                                    </div>

                                    <form onSubmit={handleDisable2FA}>
                                        <div className={styles.cardBody}>
                                            <div className={styles.twoCol}>
                                                <div className={styles.field}>
                                                    <label htmlFor="disable-pw">Account Password</label>
                                                    <input
                                                        id="disable-pw"
                                                        type="password"
                                                        value={disablePassword}
                                                        onChange={(e) => setDisablePassword(e.target.value)}
                                                        placeholder="••••••••"
                                                        required
                                                    />
                                                </div>
                                                <div className={styles.field}>
                                                    <label htmlFor="disable-code">TOTP or Backup Code</label>
                                                    <input
                                                        id="disable-code"
                                                        type="text"
                                                        value={disableCode}
                                                        onChange={(e) => setDisableCode(e.target.value)}
                                                        placeholder="000000"
                                                        required
                                                    />
                                                </div>
                                            </div>
                                        </div>
                                        <div className={styles.cardFooter}>
                                            <button type="submit" className={styles.dangerGhostOutlinedBtn} disabled={twoFaLoading}>
                                                {twoFaLoading ? 'Disabling...' : 'Disable 2FA'}
                                            </button>
                                        </div>
                                    </form>
                                </section>
                            )}

                            <section className={styles.card}>
                                <div className={styles.cardHeader}>
                                    <div>
                                        <div className={styles.titleInline}>
                                            <h3 className={styles.cardTitle}>Passkeys (WebAuthn)</h3>
                                            <span className={styles.countTag}>{passkeys.length}</span>
                                        </div>
                                        <p className={styles.cardDesc}>
                                            Sign in passwordlessly using Touch ID, Face ID, Windows Hello, or a FIDO2 security key.
                                        </p>
                                    </div>
                                </div>

                                <div className={styles.cardBody}>
                                    {!isWebAuthnSupported() ? (
                                        <div className={styles.infoNote}>
                                            Passkeys are unavailable in this browser context. Use a modern browser over HTTPS or <code>localhost</code>.
                                        </div>
                                    ) : (
                                        <form className={styles.passkeyAddForm} onSubmit={handleRegisterPasskey}>
                                            <input
                                                type="text"
                                                maxLength={64}
                                                placeholder="Passkey label (e.g. MacBook Touch ID, YubiKey 5)"
                                                value={passkeyName}
                                                onChange={(e) => setPasskeyName(e.target.value)}
                                                disabled={addingPasskey}
                                                aria-label="Passkey name"
                                            />
                                            <button
                                                type="submit"
                                                className={styles.primaryBtn}
                                                disabled={addingPasskey}
                                            >
                                                {addingPasskey ? 'Waiting for device...' : 'Add passkey'}
                                            </button>
                                        </form>
                                    )}
                                </div>

                                {passkeysLoading ? (
                                    <div className={styles.sessionsEmpty}>Loading passkeys...</div>
                                ) : passkeys.length === 0 ? (
                                    <div className={styles.sessionsEmpty}>
                                        No passkeys registered yet. Add one above for one-tap biometric or hardware sign-in.
                                    </div>
                                ) : (
                                    <div className={styles.flushList}>
                                        {passkeys.map((pk) => (
                                            <div key={String(pk.id)} className={styles.listRow}>
                                                <div className={styles.passkeyRowLeft}>
                                                    <div className={styles.passkeyIconWrap} aria-hidden="true">
                                                        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                                                            <circle cx="8" cy="15" r="4" />
                                                            <path d="M10.85 12.15 19 4" />
                                                            <path d="m18 5 2 2" />
                                                            <path d="m15 8 2 2" />
                                                        </svg>
                                                    </div>
                                                    <div className={styles.rowInfo}>
                                                        <div className={styles.rowTop}>
                                                            <span className={styles.rowTitle}>{pk.name || 'Passkey'}</span>
                                                            {pk.backup_state && (
                                                                <span className={styles.roleTag}>Synced</span>
                                                            )}
                                                        </div>
                                                        <div className={styles.rowMeta}>
                                                            <span>
                                                                Added {new Date(pk.created_at).toLocaleDateString()}
                                                            </span>
                                                            <span>·</span>
                                                            <span>
                                                                Last used:{' '}
                                                                {pk.last_used_at
                                                                    ? formatRelativeTime(pk.last_used_at)
                                                                    : 'Never'}
                                                            </span>
                                                        </div>
                                                    </div>
                                                </div>
                                                <button
                                                    type="button"
                                                    className={styles.revokeGhostBtn}
                                                    onClick={() => void handleDeletePasskey(pk)}
                                                    disabled={revokingPasskeyId === pk.id}
                                                >
                                                    {revokingPasskeyId === pk.id ? 'Revoking...' : 'Revoke'}
                                                </button>
                                            </div>
                                        ))}
                                    </div>
                                )}
                            </section>

                            <section className={styles.card}>
                                <div className={styles.cardHeader}>
                                    <div>
                                        <div className={styles.titleInline}>
                                            <h3 className={styles.cardTitle}>Cryptographic Posture</h3>
                                            <code className={styles.monoTag}>0X40V2</code>
                                        </div>
                                        <p className={styles.cardDesc}>
                                            Files are encrypted at rest with per-file AES-256-GCM keys wrapped by versioned server KEKs. Drop-Boxes configured with an offline PQ public key are sealed directly to your key — the server never holds the private key.
                                        </p>
                                    </div>
                                </div>

                                <dl className={styles.specList}>
                                    <div className={styles.specRow}>
                                        <dt>
                                            <span className={styles.specKey}>At-Rest Encryption</span>
                                            <span className={styles.specHint}>Per-file DEK envelope</span>
                                        </dt>
                                        <dd className={styles.specMono}>AES-256-GCM (0X40V2)</dd>
                                    </div>
                                    <div className={styles.specRow}>
                                        <dt>
                                            <span className={styles.specKey}>Transport TLS</span>
                                            <span className={styles.specHint}>Post-quantum key exchange</span>
                                        </dt>
                                        <dd className={styles.specMono}>X25519MLKEM768</dd>
                                    </div>
                                    <div className={styles.specRow}>
                                        <dt>
                                            <span className={styles.specKey}>Hybrid KEM</span>
                                            <span className={styles.specHint}>Offline PQ Drop-Box &amp; rescue</span>
                                        </dt>
                                        <dd className={styles.specMono}>X25519 + ML-KEM-768</dd>
                                    </div>
                                </dl>

                                <div className={styles.commandFooter}>
                                    <div className={styles.snippetBox}>
                                        <div className={styles.snippetItem}>
                                            <span className={styles.snippetLabel}>
                                                Generate an offline post-quantum keypair (for PQ Drop-Boxes &amp; recovery)
                                            </span>
                                            <div className={styles.snippetRow}>
                                                <code className={styles.snippetCode}>0x40 keygen</code>
                                                <button
                                                    type="button"
                                                    className={styles.copyBtnSm}
                                                    onClick={() => copyText('0x40 keygen', 'keygen command')}
                                                >
                                                    Copy
                                                </button>
                                            </div>
                                        </div>
                                        <div className={styles.snippetItem}>
                                            <span className={styles.snippetLabel}>
                                                Decrypt &amp; restore storage offline without a running server
                                            </span>
                                            <div className={styles.snippetRow}>
                                                <code className={styles.snippetCode}>
                                                    0x40 rescue --source ./storage --key recovery-kit.txt --out ./restored
                                                </code>
                                                <button
                                                    type="button"
                                                    className={styles.copyBtnSm}
                                                    onClick={() =>
                                                        copyText(
                                                            '0x40 rescue --source ./storage --key recovery-kit.txt --out ./restored',
                                                            'rescue command'
                                                        )
                                                    }
                                                >
                                                    Copy
                                                </button>
                                            </div>
                                        </div>
                                    </div>
                                </div>
                            </section>
                        </div>
                    )}

                    {activeTab === 'sessions' && (
                        <section className={styles.card}>
                            <div className={styles.cardHeader}>
                                <div>
                                    <div className={styles.titleInline}>
                                        <h3 className={styles.cardTitle}>Active Sessions</h3>
                                        <span className={styles.countTag}>{sessions.length}</span>
                                    </div>
                                    <p className={styles.cardDesc}>
                                        Devices currently signed in to your account.
                                    </p>
                                </div>
                                {otherSessionsCount > 0 && (
                                    <button
                                        type="button"
                                        className={styles.dangerGhostOutlinedBtn}
                                        onClick={handleRevokeAllOther}
                                        disabled={revokingId !== null}
                                    >
                                        {revokingId === 'all' ? 'Revoking...' : 'Revoke All Other'}
                                    </button>
                                )}
                            </div>

                            {sessionsLoading ? (
                                <div className={styles.sessionsEmpty}>Loading sessions...</div>
                            ) : sessions.length === 0 ? (
                                <div className={styles.sessionsEmpty}>No active sessions found.</div>
                            ) : (
                                <div className={styles.flushList}>
                                    {sessions.map((session) => {
                                        const parsed = parseUserAgent(session.user_agent);
                                        return (
                                            <div key={session.id} className={styles.listRow}>
                                                <div className={styles.rowInfo}>
                                                    <div className={styles.rowTop}>
                                                        <span className={styles.rowTitle}>
                                                            {parsed.browser} on {parsed.os}
                                                        </span>
                                                        {session.is_current && (
                                                            <span className={styles.statusInline}>
                                                                <span className={`${styles.dot} ${styles.dotSuccess}`} />
                                                                Current
                                                            </span>
                                                        )}
                                                    </div>
                                                    <div className={styles.rowMeta}>
                                                        <span>IP: {session.ip_address || 'Unknown'}</span>
                                                        <span>·</span>
                                                        <span>Last active {formatRelativeTime(session.last_used_at)}</span>
                                                        <span>·</span>
                                                        <span>Signed in {new Date(session.created_at).toLocaleDateString()}</span>
                                                    </div>
                                                </div>

                                                {!session.is_current && (
                                                    <button
                                                        type="button"
                                                        className={styles.revokeGhostBtn}
                                                        onClick={() => handleRevokeSession(session.id)}
                                                        disabled={revokingId !== null}
                                                    >
                                                        {revokingId === session.id ? 'Revoking...' : 'Revoke'}
                                                    </button>
                                                )}
                                            </div>
                                        );
                                    })}
                                </div>
                            )}
                        </section>
                    )}

                    {activeTab === 'api' && user && (
                        <div className={styles.stack}>
                            <section className={styles.card}>
                                <div className={styles.cardHeader}>
                                    <div>
                                        <h3 className={styles.cardTitle}>WebDAV &amp; CLI Connection</h3>
                                        <p className={styles.cardDesc}>
                                            Mount your 0x40 Cloud drive natively via WebDAV or automate uploads with rclone and the 0x40 CLI.
                                        </p>
                                    </div>
                                </div>

                                <div className={styles.cardBody}>
                                    <div className={styles.twoCol}>
                                        <div className={styles.field}>
                                            <label>WebDAV URL</label>
                                            <div className={styles.secretRow}>
                                                <code className={styles.secretCode}>{webdavUrl}</code>
                                                <button
                                                    type="button"
                                                    className={styles.copyBtnSm}
                                                    onClick={() => copyText(webdavUrl, 'WebDAV URL')}
                                                >
                                                    Copy
                                                </button>
                                            </div>
                                        </div>

                                        <div className={styles.field}>
                                            <label>
                                                Username
                                                {user.username && user.username !== user.email
                                                    ? ` (or ${user.username})`
                                                    : ''}
                                            </label>
                                            <div className={styles.secretRow}>
                                                <code className={styles.secretCode}>{user.email}</code>
                                                <button
                                                    type="button"
                                                    className={styles.copyBtnSm}
                                                    onClick={() => copyText(user.email, 'Username')}
                                                >
                                                    Copy
                                                </button>
                                            </div>
                                        </div>
                                    </div>

                                    <div className={styles.infoNote}>
                                        Use a Personal Access Token with <code>dav:read</code> or <code>dav:write</code> scope
                                        as your WebDAV password (your main account password is never accepted for WebDAV).
                                    </div>
                                </div>

                                <div className={styles.quickStartSection}>
                                    <div className={styles.quickStartHeader}>
                                        <h4 className={styles.subTitle}>Quick Start</h4>
                                        <div className={styles.segmentedControl} role="tablist" aria-label="Quick start client">
                                            <button
                                                type="button"
                                                role="tab"
                                                aria-selected={quickStartTab === 'macos'}
                                                className={`${styles.segmentBtn} ${quickStartTab === 'macos' ? styles.segmentActive : ''}`}
                                                onClick={() => setQuickStartTab('macos')}
                                            >
                                                macOS Finder
                                            </button>
                                            <button
                                                type="button"
                                                role="tab"
                                                aria-selected={quickStartTab === 'windows'}
                                                className={`${styles.segmentBtn} ${quickStartTab === 'windows' ? styles.segmentActive : ''}`}
                                                onClick={() => setQuickStartTab('windows')}
                                            >
                                                Windows
                                            </button>
                                            <button
                                                type="button"
                                                role="tab"
                                                aria-selected={quickStartTab === 'rclone'}
                                                className={`${styles.segmentBtn} ${quickStartTab === 'rclone' ? styles.segmentActive : ''}`}
                                                onClick={() => setQuickStartTab('rclone')}
                                            >
                                                Linux / rclone
                                            </button>
                                            <button
                                                type="button"
                                                role="tab"
                                                aria-selected={quickStartTab === 'cli'}
                                                className={`${styles.segmentBtn} ${quickStartTab === 'cli' ? styles.segmentActive : ''}`}
                                                onClick={() => setQuickStartTab('cli')}
                                            >
                                                0x40 CLI
                                            </button>
                                        </div>
                                    </div>

                                    <div className={styles.snippetBox}>
                                        {quickStartTab === 'macos' && (
                                            <div className={styles.snippetItem}>
                                                <span className={styles.snippetLabel}>
                                                    Finder → Go → Connect to Server (Cmd+K)
                                                </span>
                                                <div className={styles.snippetRow}>
                                                    <code className={styles.snippetCode}>{webdavUrl}</code>
                                                    <button
                                                        type="button"
                                                        className={styles.copyBtnSm}
                                                        onClick={() => copyText(webdavUrl, 'Finder WebDAV URL')}
                                                    >
                                                        Copy
                                                    </button>
                                                </div>
                                            </div>
                                        )}

                                        {quickStartTab === 'windows' && (
                                            <div className={styles.snippetItem}>
                                                <span className={styles.snippetLabel}>
                                                    File Explorer → Map Network Drive → Folder
                                                </span>
                                                <div className={styles.snippetRow}>
                                                    <code className={styles.snippetCode}>{webdavUrl}</code>
                                                    <button
                                                        type="button"
                                                        className={styles.copyBtnSm}
                                                        onClick={() => copyText(webdavUrl, 'WebDAV URL')}
                                                    >
                                                        Copy
                                                    </button>
                                                </div>
                                            </div>
                                        )}

                                        {quickStartTab === 'rclone' && (() => {
                                            const rcloneCmd = `rclone config create 0x40 webdav url=${posixShellQuote(webdavUrl)} vendor=other user=${posixShellQuote(user.email)} pass='<TOKEN>'`;
                                            return (
                                                <div className={styles.snippetItem}>
                                                    <span className={styles.snippetLabel}>
                                                        Configure an rclone remote in one command
                                                    </span>
                                                    <div className={styles.snippetRow}>
                                                        <code className={styles.snippetCode}>{rcloneCmd}</code>
                                                        <button
                                                            type="button"
                                                            className={styles.copyBtnSm}
                                                            onClick={() => copyText(rcloneCmd, 'rclone command')}
                                                        >
                                                            Copy
                                                        </button>
                                                    </div>
                                                </div>
                                            );
                                        })()}

                                        {quickStartTab === 'cli' && (() => {
                                            const loginCmd = `0x40 login --url ${posixShellQuote(origin)} --token '<TOKEN>'`;
                                            const pipeCmd = 'pg_dump db | 0x40 put - /backups/db.sql --share --ttl 1h --burn';
                                            return (
                                                <>
                                                    <div className={styles.snippetItem}>
                                                        <span className={styles.snippetLabel}>
                                                            1. Authenticate the CLI
                                                        </span>
                                                        <div className={styles.snippetRow}>
                                                            <code className={styles.snippetCode}>{loginCmd}</code>
                                                            <button
                                                                type="button"
                                                                className={styles.copyBtnSm}
                                                                onClick={() => copyText(loginCmd, 'CLI login command')}
                                                            >
                                                                Copy
                                                            </button>
                                                        </div>
                                                    </div>
                                                    <div className={styles.snippetItem}>
                                                        <span className={styles.snippetLabel}>
                                                            2. Stream backups &amp; create a burn-after-read share
                                                        </span>
                                                        <div className={styles.snippetRow}>
                                                            <code className={styles.snippetCode}>{pipeCmd}</code>
                                                            <button
                                                                type="button"
                                                                className={styles.copyBtnSm}
                                                                onClick={() => copyText(pipeCmd, 'CLI pipe command')}
                                                            >
                                                                Copy
                                                            </button>
                                                        </div>
                                                    </div>
                                                </>
                                            );
                                        })()}
                                    </div>
                                </div>
                            </section>

                            <section className={styles.card}>
                                <div className={styles.cardHeader}>
                                    <div>
                                        <div className={styles.titleInline}>
                                            <h3 className={styles.cardTitle}>Personal Access Tokens</h3>
                                            <code className={styles.monoTag}>0x40_pat_*</code>
                                        </div>
                                        <p className={styles.cardDesc}>
                                            Scoped tokens authenticate WebDAV mounts, rclone, and the 0x40 CLI without exposing your account password or 2FA session.
                                        </p>
                                    </div>
                                </div>

                                <div className={styles.cardBody}>
                                    {createdToken && (
                                        <div className={styles.tokenRevealBanner}>
                                            <div className={styles.tokenRevealHeader}>
                                                <span className={styles.tokenRevealTitle}>
                                                    Token &ldquo;{createdToken.token.name}&rdquo; created
                                                </span>
                                                <button
                                                    type="button"
                                                    className={styles.dismissBtn}
                                                    onClick={() => setCreatedToken(null)}
                                                >
                                                    Dismiss
                                                </button>
                                            </div>
                                            <p className={styles.tokenRevealWarn}>
                                                Copy this token now — it won&apos;t be shown again.
                                            </p>
                                            <div className={styles.secretRow}>
                                                <code className={styles.secretCodeReveal}>{createdToken.raw_token}</code>
                                                <button
                                                    type="button"
                                                    className={styles.primaryBtn}
                                                    onClick={() =>
                                                        copyText(createdToken.raw_token, 'Personal Access Token')
                                                    }
                                                >
                                                    Copy
                                                </button>
                                            </div>
                                        </div>
                                    )}

                                    <form className={styles.form} onSubmit={handleCreateToken}>
                                        <div className={styles.twoCol}>
                                            <div className={styles.field}>
                                                <label htmlFor="pat-name">Token Name</label>
                                                <input
                                                    id="pat-name"
                                                    type="text"
                                                    value={tokenName}
                                                    onChange={(e) => setTokenName(e.target.value)}
                                                    placeholder="e.g. MacBook WebDAV, Backup CLI"
                                                    maxLength={80}
                                                    required
                                                />
                                            </div>

                                            <div className={styles.field}>
                                                <label htmlFor="pat-expiration">Expiration</label>
                                                <select
                                                    id="pat-expiration"
                                                    value={expiresInDays}
                                                    onChange={(e) => setExpiresInDays(Number(e.target.value))}
                                                >
                                                    {EXPIRATION_OPTIONS.map((opt) => (
                                                        <option key={opt.value} value={opt.value}>
                                                            {opt.label}
                                                        </option>
                                                    ))}
                                                </select>
                                            </div>
                                        </div>

                                        <div className={styles.field}>
                                            <div className={styles.quickStartHeader}>
                                                <label>Scopes</label>
                                                <div
                                                    className={styles.segmentedControl}
                                                    role="group"
                                                    aria-label="Token scope presets"
                                                >
                                                    {TOKEN_SCOPE_PRESETS.map((preset) => {
                                                        const active = isPresetActive(preset.scopes);
                                                        return (
                                                            <button
                                                                key={preset.id}
                                                                type="button"
                                                                aria-pressed={active}
                                                                className={`${styles.segmentBtn} ${active ? styles.segmentActive : ''}`}
                                                                onClick={() => setSelectedScopes([...preset.scopes])}
                                                            >
                                                                {preset.label}
                                                            </button>
                                                        );
                                                    })}
                                                </div>
                                            </div>
                                            <div className={styles.scopesGrid}>
                                                {TOKEN_SCOPES.map(({ scope, description }) => {
                                                    const checked = selectedScopes.includes(scope);
                                                    return (
                                                        <label
                                                            key={scope}
                                                            className={`${styles.scopeTile} ${checked ? styles.scopeTileActive : ''}`}
                                                        >
                                                            <input
                                                                type="checkbox"
                                                                checked={checked}
                                                                onChange={() => toggleScope(scope)}
                                                            />
                                                            <span className={styles.scopeTileBody}>
                                                                <span className={styles.scopeName}>{scope}</span>
                                                                <span className={styles.scopeDesc}>{description}</span>
                                                            </span>
                                                        </label>
                                                    );
                                                })}
                                            </div>
                                        </div>

                                        <div className={styles.formActions}>
                                            <button
                                                type="submit"
                                                className={styles.primaryBtn}
                                                disabled={creatingToken}
                                            >
                                                {creatingToken ? 'Generating...' : 'Generate Token'}
                                            </button>
                                        </div>
                                    </form>
                                </div>

                                <div className={styles.listSubheader}>
                                    <h4 className={styles.subTitle}>Active Tokens</h4>
                                    <span className={styles.countTag}>{tokens.length}</span>
                                </div>

                                {tokensLoading ? (
                                    <div className={styles.sessionsEmpty}>Loading tokens...</div>
                                ) : tokens.length === 0 ? (
                                    <div className={styles.sessionsEmpty}>
                                        No active personal access tokens yet. Generate one above to connect via WebDAV or CLI.
                                    </div>
                                ) : (
                                    <div className={styles.flushList}>
                                        {tokens.map((token) => {
                                            const isExpired =
                                                Boolean(token.expires_at) &&
                                                new Date(token.expires_at as string).getTime() < Date.now();
                                            return (
                                                <div key={token.id} className={styles.listRow}>
                                                    <div className={styles.rowInfo}>
                                                        <div className={styles.rowTop}>
                                                            <span className={styles.rowTitle}>
                                                                {token.name}
                                                            </span>
                                                            <code className={styles.tokenPrefix}>
                                                                {token.prefix}…
                                                            </code>
                                                            {isExpired && (
                                                                <span className={styles.statusInline}>
                                                                    <span className={`${styles.dot} ${styles.dotError}`} />
                                                                    Expired
                                                                </span>
                                                            )}
                                                        </div>

                                                        <div className={styles.tokenScopesRow}>
                                                            {token.scopes.map((scope) => (
                                                                <span key={scope} className={styles.scopeTag}>
                                                                    {scope}
                                                                </span>
                                                            ))}
                                                        </div>

                                                        <div className={styles.rowMeta}>
                                                            <span>
                                                                Last used:{' '}
                                                                {token.last_used_at
                                                                    ? formatRelativeTime(token.last_used_at)
                                                                    : 'Never'}
                                                            </span>
                                                            <span>·</span>
                                                            <span>
                                                                Expires:{' '}
                                                                {token.expires_at
                                                                    ? new Date(token.expires_at).toLocaleDateString()
                                                                    : 'Never'}
                                                            </span>
                                                            <span>·</span>
                                                            <span>
                                                                Created {new Date(token.created_at).toLocaleDateString()}
                                                            </span>
                                                        </div>
                                                    </div>

                                                    <button
                                                        type="button"
                                                        className={styles.revokeGhostBtn}
                                                        onClick={() => handleRevokeToken(token)}
                                                        disabled={revokingTokenId !== null}
                                                    >
                                                        {revokingTokenId === token.id ? 'Revoking...' : 'Revoke'}
                                                    </button>
                                                </div>
                                            );
                                        })}
                                    </div>
                                )}
                            </section>
                        </div>
                    )}
                </div>
            </ToolBar>
        </div>
    );
}
