import { useCallback, useEffect, useId, useRef, useState, type KeyboardEvent } from 'react';
import FullPageLoader from '../../elements/FullPageLoader/FullPageLoader';
import StepUpReauthBanner from '../../elements/stepUpModal/StepUpReauthBanner';
import { authService } from '../../services/authService';
import { fileService } from '../../services/fileService';
import type { SessionInfo } from '../../types/auth';
import { copyTextToClipboard } from '../../utils/clipboard';
import { extractStepUpReauthError, isStepUpUnlockActive } from '../../utils/stepUpReauth';
import { useOidcEnabled } from '../../hooks/useOidcEnabled';
import { useToast } from '../../contexts/useToast';
import { useConfirm } from '../../contexts/confirmContext';
import { useAuth } from '../../contexts/useAuth';
import SettingsSecurityTab from './SettingsSecurityTab';
import SettingsTokensTab from './SettingsTokensTab';
import styles from './settings.module.scss';

type SettingsTab = 'profile' | '2fa' | 'sessions' | 'api';
const SETTINGS_TABS: readonly SettingsTab[] = ['profile', '2fa', 'sessions', 'api'];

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
    const { user, loading, refreshUser, setUser } = useAuth();
    const { addToast } = useToast();
    const confirm = useConfirm();
    const oidcEnabled = useOidcEnabled();
    const tabsId = useId();
    const tabRefs = useRef<Record<SettingsTab, HTMLButtonElement | null>>({
        profile: null,
        '2fa': null,
        sessions: null,
        api: null,
    });
    const hasLocalPassword = user?.has_local_password !== false;

    // Change Password state
    const [currentPassword, setCurrentPassword] = useState('');
    const [newPassword, setNewPassword] = useState('');
    const [confirmPassword, setConfirmPassword] = useState('');
    const [totpCode, setTotpCode] = useState('');
    const [revokeOtherDevices, setRevokeOtherDevices] = useState(true);
    const [changingPassword, setChangingPassword] = useState(false);
    const [passwordReauthError, setPasswordReauthError] = useState<string | null>(null);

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
            setTotpCode('');
            setPasswordReauthError(null);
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

    const handleTabKeyDown = (e: KeyboardEvent<HTMLButtonElement>, current: SettingsTab) => {
        if (e.metaKey || e.ctrlKey || e.altKey) return;
        const idx = SETTINGS_TABS.indexOf(current);
        let nextIdx = -1;
        if (e.key === 'ArrowRight') {
            nextIdx = (idx + 1) % SETTINGS_TABS.length;
        } else if (e.key === 'ArrowLeft') {
            nextIdx = (idx - 1 + SETTINGS_TABS.length) % SETTINGS_TABS.length;
        } else if (e.key === 'Home') {
            nextIdx = 0;
        } else if (e.key === 'End') {
            nextIdx = SETTINGS_TABS.length - 1;
        }
        if (nextIdx >= 0) {
            e.preventDefault();
            const nextTab = SETTINGS_TABS[nextIdx];
            setActiveTab(nextTab);
            tabRefs.current[nextTab]?.focus();
        }
    };

    const handleChangePassword = async (e: React.FormEvent) => {
        e.preventDefault();
        if (hasLocalPassword && !currentPassword) {
            addToast('Enter your current password', 'error');
            return;
        }
        if (newPassword !== confirmPassword) {
            addToast('New passwords do not match', 'error');
            return;
        }
        if (newPassword.length < 8) {
            addToast('New password must be at least 8 characters', 'error');
            return;
        }
        if (user?.totp_enabled && !totpCode.trim()) {
            addToast('Enter your 2FA authenticator or backup code to change your password', 'error');
            return;
        }

        try {
            setChangingPassword(true);
            setPasswordReauthError(null);
            await authService.changePassword(
                hasLocalPassword ? currentPassword : undefined,
                newPassword,
                revokeOtherDevices,
                user?.totp_enabled ? totpCode.trim() : undefined
            );
            setCurrentPassword('');
            setNewPassword('');
            setConfirmPassword('');
            setTotpCode('');
            if (!hasLocalPassword && user) {
                const updatedUser = { ...user, has_local_password: true };
                if (typeof authService.setCachedUser === 'function') {
                    authService.setCachedUser(updatedUser);
                }
                setUser?.(updatedUser);
                await refreshUser();
                addToast('Local password set successfully', 'success');
            } else {
                addToast('Password updated successfully', 'success');
            }
        } catch (err: unknown) {
            const errData = (
                err as { response?: { data?: { error?: string; requires_2fa?: boolean } } }
            )?.response?.data;
            if (errData?.requires_2fa) {
                void refreshUser();
            }
            const fallback = hasLocalPassword
                ? 'Failed to change password'
                : 'Failed to set local password';
            const reauth = extractStepUpReauthError(err, fallback);
            if (reauth.isReauthRequired) {
                setPasswordReauthError(reauth.message);
            }
            const msg = errData?.error || fallback;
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
                    ref={(el) => {
                        tabRefs.current.profile = el;
                    }}
                    id={`${tabsId}-tab-profile`}
                    type="button"
                    role="tab"
                    aria-selected={activeTab === 'profile'}
                    aria-controls={`${tabsId}-panel-profile`}
                    tabIndex={activeTab === 'profile' ? 0 : -1}
                    className={`${styles.tabBtn} ${activeTab === 'profile' ? styles.tabActive : ''}`}
                    onClick={() => setActiveTab('profile')}
                    onKeyDown={(e) => handleTabKeyDown(e, 'profile')}
                >
                    Profile &amp; Password
                </button>
                <button
                    ref={(el) => {
                        tabRefs.current['2fa'] = el;
                    }}
                    id={`${tabsId}-tab-2fa`}
                    type="button"
                    role="tab"
                    aria-selected={activeTab === '2fa'}
                    aria-controls={`${tabsId}-panel-2fa`}
                    tabIndex={activeTab === '2fa' ? 0 : -1}
                    className={`${styles.tabBtn} ${activeTab === '2fa' ? styles.tabActive : ''}`}
                    onClick={() => setActiveTab('2fa')}
                    onKeyDown={(e) => handleTabKeyDown(e, '2fa')}
                >
                    Security &amp; 2FA
                    {user?.totp_enabled && <span className={`${styles.dot} ${styles.dotSuccess}`} aria-hidden="true" />}
                </button>
                <button
                    ref={(el) => {
                        tabRefs.current.sessions = el;
                    }}
                    id={`${tabsId}-tab-sessions`}
                    type="button"
                    role="tab"
                    aria-selected={activeTab === 'sessions'}
                    aria-controls={`${tabsId}-panel-sessions`}
                    tabIndex={activeTab === 'sessions' ? 0 : -1}
                    className={`${styles.tabBtn} ${activeTab === 'sessions' ? styles.tabActive : ''}`}
                    onClick={() => setActiveTab('sessions')}
                    onKeyDown={(e) => handleTabKeyDown(e, 'sessions')}
                >
                    Active Sessions
                </button>
                <button
                    ref={(el) => {
                        tabRefs.current.api = el;
                    }}
                    id={`${tabsId}-tab-api`}
                    type="button"
                    role="tab"
                    aria-selected={activeTab === 'api'}
                    aria-controls={`${tabsId}-panel-api`}
                    tabIndex={activeTab === 'api' ? 0 : -1}
                    className={`${styles.tabBtn} ${activeTab === 'api' ? styles.tabActive : ''}`}
                    onClick={() => setActiveTab('api')}
                    onKeyDown={(e) => handleTabKeyDown(e, 'api')}
                >
                    API &amp; WebDAV
                </button>
            </div>

            <div
                id={`${tabsId}-panel-${activeTab}`}
                role="tabpanel"
                aria-labelledby={`${tabsId}-tab-${activeTab}`}
            >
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
                                                    aria-hidden="true"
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
                                    <h2 className={styles.cardTitle}>
                                        {hasLocalPassword ? 'Change Password' : 'Set Local Password'}
                                    </h2>
                                    <p className={styles.cardDesc}>
                                        {hasLocalPassword
                                            ? "Use a strong password you don't reuse anywhere else."
                                            : 'Set a local password so you can sign in directly or authorize sensitive security actions without relying solely on SSO.'}
                                    </p>
                                </div>
                            </div>

                            <form onSubmit={handleChangePassword}>
                                <div className={styles.cardBody}>
                                    {!hasLocalPassword && (
                                        <div className={styles.infoNote}>
                                            {isStepUpUnlockActive(user?.step_up_unlock_until) ? (
                                                <>
                                                    Temporary administrator step-up unlock active until{' '}
                                                    <strong>
                                                        {new Date(user!.step_up_unlock_until!).toLocaleTimeString()}
                                                    </strong>
                                                    . Set your local password below now.
                                                </>
                                            ) : (
                                                <>
                                                    Passwordless SSO / ForwardAuth account: set a local
                                                    password within 10 minutes of sign-in, enroll a Passkey
                                                    in the Two-Factor &amp; Security tab for biometric step-up,
                                                    or request a temporary 15-minute admin step-up unlock in
                                                    Admin → Users.
                                                </>
                                            )}
                                        </div>
                                    )}
                                    {hasLocalPassword ? (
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
                                    ) : (
                                        <div className={styles.infoNote} role="note">
                                            Your account signs in via SSO without a local password. A recent SSO sign-in within the last 10 minutes satisfies step-up verification to set a local password.
                                        </div>
                                    )}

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

                                    {user.totp_enabled && (
                                        <div className={styles.field}>
                                            <label htmlFor="change-pw-totp">2FA Authenticator or Backup Code</label>
                                            <input
                                                id="change-pw-totp"
                                                type="text"
                                                inputMode="text"
                                                autoComplete="one-time-code"
                                                value={totpCode}
                                                onChange={(e) => setTotpCode(e.target.value)}
                                                placeholder="6-digit code or backup code"
                                                required
                                            />
                                        </div>
                                    )}

                                    <label className={styles.checkboxRow}>
                                        <input
                                            type="checkbox"
                                            checked={revokeOtherDevices}
                                            onChange={(e) => setRevokeOtherDevices(e.target.checked)}
                                        />
                                        <span>
                                            {hasLocalPassword
                                                ? 'Log out all other devices after changing password'
                                                : 'Log out all other devices after setting password'}
                                        </span>
                                    </label>

                                    {passwordReauthError && (
                                        <StepUpReauthBanner
                                            message={passwordReauthError}
                                            oidcEnabled={oidcEnabled}
                                            onPasskeyVerified={() => setPasswordReauthError(null)}
                                        />
                                    )}
                                </div>

                                <div className={styles.cardFooter}>
                                    <button type="submit" className={styles.primaryBtn} disabled={changingPassword}>
                                        {changingPassword
                                            ? hasLocalPassword
                                                ? 'Updating...'
                                                : 'Saving...'
                                            : hasLocalPassword
                                              ? 'Update Password'
                                              : 'Set Local Password'}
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
                        oidcEnabled={oidcEnabled}
                    />
                )}

                {activeTab === 'sessions' && (
                    <section className={styles.card}>
                        <div className={styles.cardHeader}>
                            <div>
                                <div className={styles.titleInline}>
                                    <h2 className={styles.cardTitle}>Active Sessions</h2>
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
                                                            <span className={`${styles.dot} ${styles.dotSuccess}`} aria-hidden="true" />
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
                        refreshUser={refreshUser}
                        onCopy={copyText}
                        formatRelativeTime={formatRelativeTime}
                        oidcEnabled={oidcEnabled}
                    />
                )}
            </div>
        </div>
    );
}
