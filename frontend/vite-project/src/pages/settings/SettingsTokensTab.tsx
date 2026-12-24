import { useCallback, useEffect, useId, useRef, useState, type KeyboardEvent } from 'react';
import { authService } from '../../services/authService';
import type {
    CreateTokenResponse,
    PersonalAccessToken,
    TokenScope,
    User,
} from '../../types/auth';
import { posixShellQuote } from '../../utils/shellQuote';
import { extractStepUpReauthError } from '../../utils/stepUpReauth';
import { useOidcEnabled } from '../../hooks/useOidcEnabled';
import { useToast } from '../../contexts/useToast';
import { useConfirm } from '../../contexts/confirmContext';
import StepUpReauthBanner from '../../elements/stepUpModal/StepUpReauthBanner';
import styles from './settings.module.scss';

type QuickStartTab = 'macos' | 'windows' | 'rclone' | 'cli';

const QUICK_START_TABS: readonly { key: QuickStartTab; label: string }[] = [
    { key: 'macos', label: 'macOS Finder' },
    { key: 'windows', label: 'Windows' },
    { key: 'rclone', label: 'Linux / rclone' },
    { key: 'cli', label: '0x40 CLI' },
];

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

interface SettingsTokensTabProps {
    user: User;
    refreshUser?: () => Promise<unknown>;
    onCopy: (text: string, label: string) => Promise<void>;
    formatRelativeTime: (dateStr: string) => string;
    oidcEnabled?: boolean | null;
}

export default function SettingsTokensTab({
    user,
    refreshUser,
    onCopy,
    formatRelativeTime,
    oidcEnabled,
}: SettingsTokensTabProps) {
    const { addToast } = useToast();
    const confirm = useConfirm();
    const resolvedOidcEnabled = useOidcEnabled(oidcEnabled);
    const quickStartTabsId = useId();
    const scopesLabelId = useId();
    const quickStartTabRefs = useRef<Record<QuickStartTab, HTMLButtonElement | null>>({
        macos: null,
        windows: null,
        rclone: null,
        cli: null,
    });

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
    const [currentPassword, setCurrentPassword] = useState('');
    const [totpCode, setTotpCode] = useState('');
    const [creatingToken, setCreatingToken] = useState(false);
    const [createTokenReauthError, setCreateTokenReauthError] = useState<string | null>(null);
    const [createdToken, setCreatedToken] = useState<CreateTokenResponse | null>(null);
    const [revokingTokenId, setRevokingTokenId] = useState<string | null>(null);
    const [quickStartTab, setQuickStartTab] = useState<QuickStartTab>('macos');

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
        void loadTokens();
    }, [loadTokens]);

    const toggleScope = (scope: TokenScope) => {
        setSelectedScopes((prev) =>
            prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]
        );
    };

    const isPresetActive = (presetScopes: TokenScope[]) =>
        selectedScopes.length === presetScopes.length &&
        presetScopes.every((scope) => selectedScopes.includes(scope));

    const handleQuickStartTabKeyDown = (
        e: KeyboardEvent<HTMLButtonElement>,
        current: QuickStartTab
    ) => {
        if (e.metaKey || e.ctrlKey || e.altKey) return;
        const idx = QUICK_START_TABS.findIndex((t) => t.key === current);
        let nextIdx = -1;
        if (e.key === 'ArrowRight') {
            nextIdx = (idx + 1) % QUICK_START_TABS.length;
        } else if (e.key === 'ArrowLeft') {
            nextIdx = (idx - 1 + QUICK_START_TABS.length) % QUICK_START_TABS.length;
        } else if (e.key === 'Home') {
            nextIdx = 0;
        } else if (e.key === 'End') {
            nextIdx = QUICK_START_TABS.length - 1;
        }
        if (nextIdx >= 0) {
            e.preventDefault();
            const nextKey = QUICK_START_TABS[nextIdx].key;
            setQuickStartTab(nextKey);
            quickStartTabRefs.current[nextKey]?.focus();
        }
    };

    const hasLocalPassword = user?.has_local_password !== false;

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
        if (hasLocalPassword && !currentPassword) {
            addToast('Enter your current password to generate a token', 'error');
            return;
        }
        if (user.totp_enabled && !totpCode.trim()) {
            addToast('Enter your 2FA authenticator or backup code to generate a token', 'error');
            return;
        }

        try {
            setCreatingToken(true);
            setCreateTokenReauthError(null);
            const res = await authService.createToken({
                name: trimmedName,
                scopes: selectedScopes,
                ...(expiresInDays > 0 ? { expires_in_days: expiresInDays } : {}),
                ...(hasLocalPassword ? { current_password: currentPassword } : {}),
                ...(user.totp_enabled ? { totp_code: totpCode.trim() } : {}),
            });
            setCreatedToken(res);
            setTokens((prev) => [res.token, ...prev]);
            setTokenName('');
            setExpiresInDays(90);
            setCurrentPassword('');
            setTotpCode('');
            addToast('Personal Access Token created', 'success');
        } catch (err: unknown) {
            const errData = (
                err as { response?: { data?: { error?: string; requires_2fa?: boolean } } }
            )?.response?.data;
            if (errData?.requires_2fa) {
                void refreshUser?.();
            }
            const reauth = extractStepUpReauthError(err, 'Failed to create token');
            if (reauth.isReauthRequired) {
                setCreateTokenReauthError(reauth.message);
            }
            const msg = errData?.error || 'Failed to create token';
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

    const origin = window.location.origin;
    const webdavUrl = `${origin}/dav/`;

    return (
        <div className={styles.stack}>
            <section className={styles.card}>
                <div className={styles.cardHeader}>
                    <div>
                        <h2 className={styles.cardTitle}>WebDAV &amp; CLI Connection</h2>
                        <p className={styles.cardDesc}>
                            Mount your 0x40 Cloud drive natively via WebDAV or automate uploads with rclone and the 0x40 CLI.
                        </p>
                    </div>
                </div>

                <div className={styles.cardBody}>
                    <div className={styles.twoCol}>
                        <div className={styles.field}>
                            <span className={styles.fieldLabel}>WebDAV URL</span>
                            <div className={styles.secretRow}>
                                <code className={styles.secretCode}>{webdavUrl}</code>
                                <button
                                    type="button"
                                    className={styles.copyBtnSm}
                                    onClick={() => void onCopy(webdavUrl, 'WebDAV URL')}
                                >
                                    Copy
                                </button>
                            </div>
                        </div>

                        <div className={styles.field}>
                            <span className={styles.fieldLabel}>
                                Username
                                {user.username && user.username !== user.email
                                    ? ` (or ${user.username})`
                                    : ''}
                            </span>
                            <div className={styles.secretRow}>
                                <code className={styles.secretCode}>{user.email}</code>
                                <button
                                    type="button"
                                    className={styles.copyBtnSm}
                                    onClick={() => void onCopy(user.email, 'Username')}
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
                        <h3 className={styles.subTitle}>Quick Start</h3>
                        <div className={styles.segmentedControl} role="tablist" aria-label="Quick start client">
                            {QUICK_START_TABS.map((tab) => {
                                const isActive = quickStartTab === tab.key;
                                return (
                                    <button
                                        key={tab.key}
                                        ref={(el) => {
                                            quickStartTabRefs.current[tab.key] = el;
                                        }}
                                        id={`${quickStartTabsId}-tab-${tab.key}`}
                                        type="button"
                                        role="tab"
                                        aria-selected={isActive}
                                        aria-controls={`${quickStartTabsId}-panel-${tab.key}`}
                                        tabIndex={isActive ? 0 : -1}
                                        className={`${styles.segmentBtn} ${isActive ? styles.segmentActive : ''}`}
                                        onClick={() => setQuickStartTab(tab.key)}
                                        onKeyDown={(e) => handleQuickStartTabKeyDown(e, tab.key)}
                                    >
                                        {tab.label}
                                    </button>
                                );
                            })}
                        </div>
                    </div>

                    <div
                        id={`${quickStartTabsId}-panel-${quickStartTab}`}
                        role="tabpanel"
                        aria-labelledby={`${quickStartTabsId}-tab-${quickStartTab}`}
                        className={styles.snippetBox}
                    >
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
                                        onClick={() => void onCopy(webdavUrl, 'Finder WebDAV URL')}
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
                                        onClick={() => void onCopy(webdavUrl, 'WebDAV URL')}
                                    >
                                        Copy
                                    </button>
                                </div>
                            </div>
                        )}

                        {quickStartTab === 'rclone' && (() => {
                            const rcloneCmd = `rclone config create ox40 webdav url=${posixShellQuote(webdavUrl)} vendor=other user=${posixShellQuote(user.email)}`;
                            return (
                                <div className={styles.snippetItem}>
                                    <span className={styles.snippetLabel}>
                                        Configure an rclone remote without leaking your token in shell arguments
                                    </span>
                                    <div className={styles.snippetRow}>
                                        <code className={styles.snippetCode}>{rcloneCmd}</code>
                                        <button
                                            type="button"
                                            className={styles.copyBtnSm}
                                            onClick={() => void onCopy(rcloneCmd, 'rclone command')}
                                        >
                                            Copy
                                        </button>
                                    </div>
                                    <p className={styles.snippetHint}>
                                        Supply the token via the <code>RCLONE_CONFIG_OX40_PASS</code> environment variable (obfuscated with <code>rclone obscure</code>) or enter it interactively instead of passing <code>pass=</code> on the command line.
                                    </p>
                                </div>
                            );
                        })()}

                        {quickStartTab === 'cli' && (() => {
                            const loginCmd = `printf '%s\\n' '<TOKEN>' | 0x40 login --url ${posixShellQuote(origin)} --token-stdin`;
                            const pipeCmd = 'pg_dump db | 0x40 put - /backups/db.sql --share --ttl 1h --burn';
                            return (
                                <>
                                    <div className={styles.snippetItem}>
                                        <span className={styles.snippetLabel}>
                                            1. Authenticate the CLI (reads PAT from stdin, never exposed in argv)
                                        </span>
                                        <div className={styles.snippetRow}>
                                            <code className={styles.snippetCode}>{loginCmd}</code>
                                            <button
                                                type="button"
                                                className={styles.copyBtnSm}
                                                onClick={() => void onCopy(loginCmd, 'CLI login command')}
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
                                                onClick={() => void onCopy(pipeCmd, 'CLI pipe command')}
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
                            <h2 className={styles.cardTitle}>Personal Access Tokens</h2>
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
                                        void onCopy(createdToken.raw_token, 'Personal Access Token')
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
                                <span id={scopesLabelId} className={styles.fieldLabel}>
                                    Scopes
                                </span>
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
                            <div
                                className={styles.scopesGrid}
                                role="group"
                                aria-labelledby={scopesLabelId}
                            >
                                {TOKEN_SCOPES.map(({ scope, description }) => {
                                    const checked = selectedScopes.includes(scope);
                                    const scopeId = `pat-scope-${scope.replace(':', '-')}`;
                                    return (
                                        <label
                                            key={scope}
                                            htmlFor={scopeId}
                                            className={`${styles.scopeTile} ${checked ? styles.scopeTileActive : ''}`}
                                        >
                                            <input
                                                id={scopeId}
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

                        {!hasLocalPassword && (
                            <div className={styles.infoNote} role="note">
                                Your account signs in via SSO without a local password. A recent SSO sign-in within the last 10 minutes satisfies step-up verification to generate a personal access token.
                            </div>
                        )}

                        {(hasLocalPassword || user.totp_enabled) && (
                            <div className={hasLocalPassword && user.totp_enabled ? styles.twoCol : undefined}>
                                {hasLocalPassword && (
                                    <div className={styles.field}>
                                        <label htmlFor="pat-current-password">Current Password</label>
                                        <input
                                            id="pat-current-password"
                                            type="password"
                                            autoComplete="current-password"
                                            value={currentPassword}
                                            onChange={(e) => setCurrentPassword(e.target.value)}
                                            placeholder="••••••••"
                                            disabled={creatingToken}
                                            required
                                        />
                                    </div>
                                )}

                                {user.totp_enabled && (
                                    <div className={styles.field}>
                                        <label htmlFor="pat-totp-code">2FA Authenticator or Backup Code</label>
                                        <input
                                            id="pat-totp-code"
                                            type="text"
                                            inputMode="text"
                                            autoComplete="one-time-code"
                                            value={totpCode}
                                            onChange={(e) => setTotpCode(e.target.value)}
                                            placeholder="6-digit code or backup code"
                                            disabled={creatingToken}
                                            required
                                        />
                                    </div>
                                )}
                            </div>
                        )}

                        {createTokenReauthError && (
                            <StepUpReauthBanner
                                message={createTokenReauthError}
                                oidcEnabled={resolvedOidcEnabled}
                            />
                        )}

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
                    <h3 className={styles.subTitle}>Active Tokens</h3>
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
                                        onClick={() => void handleRevokeToken(token)}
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
    );
}
