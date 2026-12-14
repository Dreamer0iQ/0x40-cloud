import { useCallback, useEffect, useState } from 'react';
import FullPageLoader from '../../elements/FullPageLoader/FullPageLoader';
import { authService } from '../../services/authService';
import { fileService } from '../../services/fileService';
import type { SessionInfo } from '../../types/auth';
import { copyTextToClipboard } from '../../utils/clipboard';
import { useToast } from '../../contexts/useToast';
import { useConfirm } from '../../contexts/confirmContext';
import { useAuth } from '../../contexts/useAuth';
import SettingsSecurityTab from './SettingsSecurityTab';
import SettingsTokensTab from './SettingsTokensTab';
import styles from './settings.module.scss';

type SettingsTab = 'profile' | '2fa' | 'sessions' | 'api';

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

    // Sessions state
    const [sessions, setSessions] = useState<SessionInfo[]>([]);
    const [sessionsLoading, setSessionsLoading] = useState(false);
    const [revokingId, setRevokingId] = useState<string | null>(null);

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

    useEffect(() => {
        if (activeTab !== 'profile') {
            setCurrentPassword('');
            setNewPassword('');
            setConfirmPassword('');
        }
        if (activeTab === 'sessions') {
            void loadSessions();
        }
    }, [activeTab, loadSessions]);

    const copyText = useCallback(
        async (text: string, label: string) => {
            const ok = await copyTextToClipboard(text);
            if (ok) {
                addToast(`${label} copied`, 'success');
            } else {
                addToast('Failed to copy', 'error');
            }
        },
        [addToast]
    );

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

    if (loading) {
        return (
            <div className={styles.container}>
                <FullPageLoader />
            </div>
        );
    }

    const otherSessionsCount = sessions.filter((s) => !s.is_current).length;

    return (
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
                                        autoComplete="current-password"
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
                                            autoComplete="new-password"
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
                                            autoComplete="new-password"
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
                <SettingsSecurityTab
                    user={user}
                    refreshUser={refreshUser}
                    onCopy={copyText}
                    formatRelativeTime={formatRelativeTime}
                />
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
                                                onClick={() => void handleRevokeSession(session.id)}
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
                <SettingsTokensTab
                    user={user}
                    onCopy={copyText}
                    formatRelativeTime={formatRelativeTime}
                />
            )}
        </div>
    );
}
