import { useEffect, useState } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import ToolBar from '../../elements/toolBar/toolbar';
import SearchBar from '../../elements/searchBar/searchbar';
import FullPageLoader from '../../elements/FullPageLoader/FullPageLoader';
import { authService } from '../../services/authService';
import { fileService } from '../../services/fileService';
import type { User, SessionInfo, Setup2FAResponse } from '../../types/auth';
import { useToast } from '../../contexts/toastContext';
import styles from './settings.module.scss';

type SettingsTab = 'profile' | '2fa' | 'sessions';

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
    const [user, setUser] = useState<User | null>(null);
    const [loading, setLoading] = useState(true);
    const { addToast } = useToast();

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

    // Sessions state
    const [sessions, setSessions] = useState<SessionInfo[]>([]);
    const [sessionsLoading, setSessionsLoading] = useState(false);
    const [revokingId, setRevokingId] = useState<string | null>(null);

    const loadProfile = async () => {
        try {
            const me = await authService.getMe();
            setUser(me);
        } catch (err) {
            console.error('Failed to load profile:', err);
            addToast('Failed to load account settings', 'error');
        } finally {
            setLoading(false);
        }
    };

    const loadSessions = async () => {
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
    };

    useEffect(() => {
        loadProfile();
    }, []);

    useEffect(() => {
        if (activeTab === 'sessions') {
            loadSessions();
        }
    }, [activeTab]);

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
        if (newPassword.length < 6) {
            addToast('New password must be at least 6 characters', 'error');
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
            const updated = await authService.getMe();
            setUser(updated);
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
            const updated = await authService.getMe();
            setUser(updated);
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
        if (!confirm('Log out all other active devices?')) return;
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

    if (loading) {
        return <FullPageLoader />;
    }

    const otherSessionsCount = sessions.filter((s) => !s.is_current).length;

    return (
        <div className={styles.wrapper}>
            <ToolBar>
                <SearchBar />
                <div className={styles.container}>
                    <div className={styles.pageHeader}>
                        <h1>Settings</h1>
                        <p>Manage your account security, two-factor authentication, and active devices.</p>
                    </div>

                    <div className={styles.tabs}>
                        <button
                            type="button"
                            className={`${styles.tabBtn} ${activeTab === 'profile' ? styles.tabActive : ''}`}
                            onClick={() => setActiveTab('profile')}
                        >
                            Profile &amp; Password
                        </button>
                        <button
                            type="button"
                            className={`${styles.tabBtn} ${activeTab === '2fa' ? styles.tabActive : ''}`}
                            onClick={() => setActiveTab('2fa')}
                        >
                            Two-Factor Auth
                            {user?.totp_enabled && <span className={styles.dotGreen} />}
                        </button>
                        <button
                            type="button"
                            className={`${styles.tabBtn} ${activeTab === 'sessions' ? styles.tabActive : ''}`}
                            onClick={() => setActiveTab('sessions')}
                        >
                            Active Sessions
                        </button>
                    </div>

                    {activeTab === 'profile' && user && (
                        <div className={styles.stack}>
                            <section className={styles.card}>
                                <div className={styles.profileRow}>
                                    <div className={styles.avatar}>
                                        {user.username.slice(0, 2).toUpperCase()}
                                    </div>
                                    <div className={styles.profileInfo}>
                                        <div className={styles.profileNameRow}>
                                            <h2>{user.username}</h2>
                                            <span className={`${styles.pill} ${user.role === 'admin' ? styles.pillAccent : ''}`}>
                                                {user.role === 'admin' ? 'Admin' : 'User'}
                                            </span>
                                            <span className={`${styles.pill} ${user.totp_enabled ? styles.pillSuccess : ''}`}>
                                                {user.totp_enabled ? '2FA Enabled' : '2FA Off'}
                                            </span>
                                        </div>
                                        <div className={styles.profileEmail}>{user.email}</div>
                                        <div className={styles.profileMeta}>
                                            Member since {new Date(user.created_at).toLocaleDateString()} • Quota:{' '}
                                            {user.storage_limit > 0
                                                ? fileService.formatFileSize(user.storage_limit)
                                                : 'System default'}
                                        </div>
                                    </div>
                                </div>
                            </section>

                            <section className={styles.card}>
                                <h3 className={styles.cardTitle}>Change Password</h3>
                                <p className={styles.cardDesc}>
                                    Use a strong password you don't reuse anywhere else.
                                </p>

                                <form className={styles.form} onSubmit={handleChangePassword}>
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
                                                placeholder="••••••••"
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

                                    <div className={styles.formActions}>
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
                                    <div className={styles.statusBannerSuccess}>
                                        Two-Factor Authentication is now enabled!
                                    </div>
                                    <h3 className={styles.cardTitle}>Save Your Backup Codes</h3>
                                    <p className={styles.cardDesc}>
                                        Store these one-time recovery codes in a safe place. Each code can be used once if you lose access to your authenticator app. You won't be able to view them again.
                                    </p>

                                    <div className={styles.backupGrid}>
                                        {backupCodes.map((code) => (
                                            <code key={code} className={styles.backupCode}>{code}</code>
                                        ))}
                                    </div>

                                    <div className={styles.formActions}>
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
                                            I've Saved Them
                                        </button>
                                    </div>
                                </section>
                            ) : !user.totp_enabled ? (
                                <section className={styles.card}>
                                    <h3 className={styles.cardTitle}>Two-Factor Authentication (TOTP)</h3>
                                    <p className={styles.cardDesc}>
                                        Protect your 0x40 Cloud account with an authenticator app such as Google Authenticator, 1Password, Bitwarden, or Authy.
                                    </p>

                                    {!setupData ? (
                                        <div className={styles.formActions}>
                                            <button
                                                type="button"
                                                className={styles.primaryBtn}
                                                onClick={handleStart2FA}
                                                disabled={twoFaLoading}
                                            >
                                                {twoFaLoading ? 'Preparing...' : 'Enable 2FA'}
                                            </button>
                                        </div>
                                    ) : (
                                        <div className={styles.wizardGrid}>
                                            <div className={styles.qrCol}>
                                                <div className={styles.qrBox}>
                                                    <QRCodeSVG
                                                        value={setupData.otpauth_url}
                                                        size={180}
                                                        bgColor="#FFFFFF"
                                                        fgColor="#1E1E1E"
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
                                                            className={styles.secondaryBtn}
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
                                    )}
                                </section>
                            ) : (
                                <section className={styles.card}>
                                    <div className={styles.statusBannerSuccess}>
                                        Two-Factor Authentication is currently enabled on your account.
                                    </div>
                                    <h3 className={styles.cardTitle}>Disable Two-Factor Authentication</h3>
                                    <p className={styles.cardDesc}>
                                        To turn off 2FA, confirm your account password and enter a current 6-digit authenticator code (or a backup code).
                                    </p>

                                    <form className={styles.form} onSubmit={handleDisable2FA}>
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
                                        <div className={styles.formActions}>
                                            <button type="submit" className={styles.dangerBtn} disabled={twoFaLoading}>
                                                {twoFaLoading ? 'Disabling...' : 'Disable 2FA'}
                                            </button>
                                        </div>
                                    </form>
                                </section>
                            )}
                        </div>
                    )}

                    {activeTab === 'sessions' && (
                        <section className={styles.card}>
                            <div className={styles.sessionsHeader}>
                                <div>
                                    <h3 className={styles.cardTitle}>Active Sessions</h3>
                                    <p className={styles.cardDesc} style={{ marginBottom: 0 }}>
                                        Devices currently signed in to your account ({sessions.length}).
                                    </p>
                                </div>
                                {otherSessionsCount > 0 && (
                                    <button
                                        type="button"
                                        className={styles.dangerBtn}
                                        onClick={handleRevokeAllOther}
                                        disabled={revokingId !== null}
                                    >
                                        {revokingId === 'all' ? 'Revoking...' : 'Revoke All Other Sessions'}
                                    </button>
                                )}
                            </div>

                            {sessionsLoading ? (
                                <div className={styles.sessionsEmpty}>Loading sessions...</div>
                            ) : sessions.length === 0 ? (
                                <div className={styles.sessionsEmpty}>No active sessions found.</div>
                            ) : (
                                <div className={styles.sessionsList}>
                                    {sessions.map((session) => {
                                        const parsed = parseUserAgent(session.user_agent);
                                        return (
                                            <div key={session.id} className={styles.sessionRow}>
                                                <div className={styles.sessionInfo}>
                                                    <div className={styles.sessionTop}>
                                                        <span className={styles.sessionDevice}>
                                                            {parsed.browser} on {parsed.os}
                                                        </span>
                                                        {session.is_current && (
                                                            <span className={`${styles.pill} ${styles.pillAccent}`}>
                                                                Current session
                                                            </span>
                                                        )}
                                                    </div>
                                                    <div className={styles.sessionMeta}>
                                                        <span>IP: {session.ip_address || 'Unknown'}</span>
                                                        <span>•</span>
                                                        <span>Last active {formatRelativeTime(session.last_used_at)}</span>
                                                        <span>•</span>
                                                        <span>Signed in {new Date(session.created_at).toLocaleDateString()}</span>
                                                    </div>
                                                </div>

                                                {!session.is_current && (
                                                    <button
                                                        type="button"
                                                        className={styles.revokeBtn}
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
                </div>
            </ToolBar>
        </div>
    );
}
