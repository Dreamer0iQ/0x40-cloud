import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import { authService } from '../../services/authService';
import type { PasskeyInfo, Setup2FAResponse, StepUpCredentials, User } from '../../types/auth';
import { formatWebAuthnError, isWebAuthnSupported } from '../../utils/webauthn';
import { extractStepUpReauthError } from '../../utils/stepUpReauth';
import { useDialogA11y } from '../../hooks/useDialogA11y';
import { useOidcEnabled } from '../../hooks/useOidcEnabled';
import { useToast } from '../../contexts/useToast';
import StepUpModal from '../../elements/stepUpModal/StepUpModal';
import StepUpReauthBanner from '../../elements/stepUpModal/StepUpReauthBanner';
import styles from './settings.module.scss';

const RESCUE_CMD = '0x40 rescue --source ./backend/storage --key recovery-kit.txt --out ./restored';

interface SettingsSecurityTabProps {
    user: User;
    refreshUser: () => Promise<unknown>;
    onCopy: (text: string, label: string) => Promise<void>;
    formatRelativeTime: (dateStr: string) => string;
    oidcEnabled?: boolean | null;
}

export default function SettingsSecurityTab({
    user,
    refreshUser,
    onCopy,
    formatRelativeTime,
    oidcEnabled,
}: SettingsSecurityTabProps) {
    const { addToast } = useToast();
    const resolvedOidcEnabled = useOidcEnabled(oidcEnabled);
    const revokeTitleId = useId();
    const revokeDescId = useId();
    const revokeModalRef = useRef<HTMLDivElement>(null);

    const hasLocalPassword = user.has_local_password !== false;

    // 2FA state
    const [setupData, setSetupData] = useState<Setup2FAResponse | null>(null);
    const [verifyCode, setVerifyCode] = useState('');
    const [backupCodes, setBackupCodes] = useState<string[] | null>(null);
    const [twoFaLoading, setTwoFaLoading] = useState(false);
    const [twoFaStepUpOpen, setTwoFaStepUpOpen] = useState(false);
    const [enable2FAReauthError, setEnable2FAReauthError] = useState<string | null>(null);
    const [disablePassword, setDisablePassword] = useState('');
    const [disableCode, setDisableCode] = useState('');
    const [disable2FAReauthError, setDisable2FAReauthError] = useState<string | null>(null);

    // Passkeys (WebAuthn) state
    const [passkeys, setPasskeys] = useState<PasskeyInfo[]>([]);
    const [passkeysLoading, setPasskeysLoading] = useState(false);
    const [passkeyName, setPasskeyName] = useState('');
    const [passkeyRegPassword, setPasskeyRegPassword] = useState('');
    const [passkeyRegTotp, setPasskeyRegTotp] = useState('');
    const [addingPasskey, setAddingPasskey] = useState(false);
    const [registerPasskeyReauthError, setRegisterPasskeyReauthError] = useState<string | null>(null);

    // Step-up revoke passkey modal state
    const [revokeTarget, setRevokeTarget] = useState<PasskeyInfo | null>(null);
    const [revokePassword, setRevokePassword] = useState('');
    const [revokeTotp, setRevokeTotp] = useState('');
    const [revokingPasskeyId, setRevokingPasskeyId] = useState<string | number | null>(null);
    const [revokePasskeyReauthError, setRevokePasskeyReauthError] = useState<string | null>(null);

    const closeRevokeModal = useCallback(() => {
        if (revokingPasskeyId !== null) return;
        setRevokeTarget(null);
        setRevokePassword('');
        setRevokeTotp('');
        setRevokePasskeyReauthError(null);
    }, [revokingPasskeyId]);

    useDialogA11y({
        isOpen: Boolean(revokeTarget),
        containerRef: revokeModalRef,
        onClose: closeRevokeModal,
        closeOnEscape: revokingPasskeyId === null,
    });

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

    useEffect(() => {
        void loadPasskeys();
    }, [loadPasskeys]);

    const handleStart2FA = async () => {
        setEnable2FAReauthError(null);
        if (hasLocalPassword) {
            setTwoFaStepUpOpen(true);
            return;
        }
        try {
            setTwoFaLoading(true);
            const data = await authService.setup2FA({});
            setSetupData(data);
            setVerifyCode('');
            setBackupCodes(null);
        } catch (err: unknown) {
            const reauth = extractStepUpReauthError(err, 'Failed to initialize 2FA setup');
            if (reauth.isReauthRequired) {
                setEnable2FAReauthError(reauth.message);
            }
            addToast(reauth.message, 'error');
        } finally {
            setTwoFaLoading(false);
        }
    };

    const handleConfirmStart2FA = async (creds: StepUpCredentials) => {
        try {
            setTwoFaLoading(true);
            setEnable2FAReauthError(null);
            const data = await authService.setup2FA(
                creds.current_password ? { current_password: creds.current_password } : {}
            );
            setSetupData(data);
            setVerifyCode('');
            setBackupCodes(null);
            setTwoFaStepUpOpen(false);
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
        if ((hasLocalPassword && !disablePassword) || !disableCode.trim()) return;
        try {
            setTwoFaLoading(true);
            setDisable2FAReauthError(null);
            await authService.disable2FA(
                hasLocalPassword ? disablePassword : undefined,
                disableCode.trim()
            );
            setDisablePassword('');
            setDisableCode('');
            setBackupCodes(null);
            await refreshUser();
            addToast('Two-factor authentication disabled', 'success');
        } catch (err: unknown) {
            const reauth = extractStepUpReauthError(err, 'Failed to disable 2FA');
            if (reauth.isReauthRequired) {
                setDisable2FAReauthError(reauth.message);
            }
            addToast(reauth.message, 'error');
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
        if (hasLocalPassword && !passkeyRegPassword) {
            addToast('Enter your current password to register a passkey', 'error');
            return;
        }
        if (user.totp_enabled && !passkeyRegTotp.trim()) {
            addToast('Enter your 2FA authenticator or backup code to register a passkey', 'error');
            return;
        }
        try {
            setAddingPasskey(true);
            setRegisterPasskeyReauthError(null);
            await authService.registerPasskey(passkeyName.trim() || 'Passkey', {
                ...(hasLocalPassword ? { current_password: passkeyRegPassword } : {}),
                ...(user.totp_enabled ? { totp_code: passkeyRegTotp.trim() } : {}),
            });
            setPasskeyName('');
            setPasskeyRegPassword('');
            setPasskeyRegTotp('');
            await loadPasskeys();
            addToast('Passkey registered', 'success');
        } catch (err: unknown) {
            const errData = (
                err as { response?: { data?: { error?: string; requires_2fa?: boolean } } }
            )?.response?.data;
            if (errData?.requires_2fa) {
                void refreshUser();
            }
            const reauth = extractStepUpReauthError(err, 'Failed to register passkey');
            if (reauth.isReauthRequired) {
                setRegisterPasskeyReauthError(reauth.message);
            }
            addToast(formatWebAuthnError(err, 'Failed to register passkey'), 'error');
        } finally {
            setAddingPasskey(false);
        }
    };

    const handleOpenRevokePasskey = (pk: PasskeyInfo) => {
        setRevokeTarget(pk);
        setRevokePassword('');
        setRevokeTotp('');
        setRevokePasskeyReauthError(null);
    };

    const handleConfirmDeletePasskey = async (e: React.FormEvent) => {
        e.preventDefault();
        if (!revokeTarget) return;
        if (hasLocalPassword && !revokePassword) {
            addToast('Enter your current password to revoke this passkey', 'error');
            return;
        }
        if (user.totp_enabled && !revokeTotp.trim()) {
            addToast('Enter your 2FA authenticator or backup code to revoke this passkey', 'error');
            return;
        }

        const targetId = revokeTarget.id;
        try {
            setRevokingPasskeyId(targetId);
            setRevokePasskeyReauthError(null);
            await authService.deletePasskey(targetId, {
                ...(hasLocalPassword ? { current_password: revokePassword } : {}),
                ...(user.totp_enabled ? { totp_code: revokeTotp.trim() } : {}),
            });
            setPasskeys((prev) => prev.filter((item) => item.id !== targetId));
            setRevokeTarget(null);
            setRevokePassword('');
            setRevokeTotp('');
            addToast('Passkey revoked', 'success');
        } catch (err: unknown) {
            const errData = (
                err as { response?: { data?: { error?: string; requires_2fa?: boolean } } }
            )?.response?.data;
            if (errData?.requires_2fa) {
                void refreshUser();
            }
            const reauth = extractStepUpReauthError(err, 'Failed to revoke passkey');
            if (reauth.isReauthRequired) {
                setRevokePasskeyReauthError(reauth.message);
            }
            const msg = errData?.error || 'Failed to revoke passkey';
            addToast(msg, 'error');
        } finally {
            setRevokingPasskeyId(null);
        }
    };

    return (
        <div className={styles.stack}>
            {backupCodes && backupCodes.length > 0 ? (
                <section className={styles.card}>
                    <div className={styles.statusStrip}>
                        <span className={`${styles.dot} ${styles.dotSuccess}`} />
                        <span>Two-Factor Authentication is now enabled.</span>
                    </div>
                    <div className={styles.cardHeader}>
                        <div>
                            <h2 className={styles.cardTitle}>Save Your Backup Codes</h2>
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
                            onClick={() => void onCopy(backupCodes.join('\n'), 'Backup codes')}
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
                                <h2 className={styles.cardTitle}>Two-Factor Authentication (TOTP)</h2>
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

                    {!setupData && (!hasLocalPassword || enable2FAReauthError) && (
                        <div className={styles.cardBody}>
                            {!hasLocalPassword && (
                                <div className={styles.infoNote}>
                                    Your account signs in via SSO without a local password. A recent SSO sign-in within the last 10 minutes satisfies step-up verification to enable 2FA.
                                </div>
                            )}
                            {enable2FAReauthError && (
                                <StepUpReauthBanner
                                    message={enable2FAReauthError}
                                    oidcEnabled={resolvedOidcEnabled}
                                />
                            )}
                        </div>
                    )}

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
                                            title="QR code for two-factor authentication setup"
                                        />
                                    </div>
                                    <span className={styles.qrLabel}>Scan with your authenticator app</span>
                                </div>

                                <div className={styles.setupCol}>
                                    <div className={styles.field}>
                                        <span className={styles.fieldLabel}>Manual Setup Secret</span>
                                        <div className={styles.secretRow}>
                                            <code className={styles.secretCode}>{setupData.secret}</code>
                                            <button
                                                type="button"
                                                className={styles.copyBtnSm}
                                                onClick={() => void onCopy(setupData.secret, 'Secret key')}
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
                                                autoComplete="one-time-code"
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
                            <h2 className={styles.cardTitle}>Disable Two-Factor Authentication</h2>
                            <p className={styles.cardDesc}>
                                {hasLocalPassword
                                    ? 'To turn off 2FA, confirm your account password and enter a current 6-digit authenticator code (or a backup code).'
                                    : 'To turn off 2FA, enter a current 6-digit authenticator code (or a backup code).'}
                            </p>
                        </div>
                    </div>

                    <form onSubmit={handleDisable2FA}>
                        <div className={styles.cardBody}>
                            {!hasLocalPassword && (
                                <div className={styles.infoNote} role="note">
                                    Your account signs in via SSO without a local password. A recent SSO sign-in within the last 10 minutes satisfies step-up verification to disable 2FA.
                                </div>
                            )}
                            <div className={hasLocalPassword ? styles.twoCol : undefined}>
                                {hasLocalPassword && (
                                    <div className={styles.field}>
                                        <label htmlFor="disable-pw">Account Password</label>
                                        <input
                                            id="disable-pw"
                                            type="password"
                                            autoComplete="current-password"
                                            value={disablePassword}
                                            onChange={(e) => setDisablePassword(e.target.value)}
                                            placeholder="••••••••"
                                            required
                                        />
                                    </div>
                                )}
                                <div className={styles.field}>
                                    <label htmlFor="disable-code">TOTP or Backup Code</label>
                                    <input
                                        id="disable-code"
                                        type="text"
                                        autoComplete="one-time-code"
                                        value={disableCode}
                                        onChange={(e) => setDisableCode(e.target.value)}
                                        placeholder="000000"
                                        required
                                    />
                                </div>
                            </div>
                            {disable2FAReauthError && (
                                <StepUpReauthBanner
                                    message={disable2FAReauthError}
                                    oidcEnabled={resolvedOidcEnabled}
                                />
                            )}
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
                            <h2 className={styles.cardTitle}>Passkeys (WebAuthn)</h2>
                            <span className={styles.countTag}>{passkeys.length}</span>
                        </div>
                        <p className={styles.cardDesc}>
                            {hasLocalPassword
                                ? `Sign in passwordlessly using Touch ID, Face ID, Windows Hello, or a FIDO2 security key. Confirm your password${user.totp_enabled ? ' and 2FA code' : ''} before enrolling or revoking a passkey.`
                                : `Sign in passwordlessly using Touch ID, Face ID, Windows Hello, or a FIDO2 security key. A recent SSO sign-in${user.totp_enabled ? ' and your 2FA code are' : ' is'} required before enrolling or revoking a passkey.`}
                        </p>
                    </div>
                </div>

                <div className={styles.cardBody}>
                    {!isWebAuthnSupported() ? (
                        <div className={styles.infoNote}>
                            Passkeys are unavailable in this browser context. Use a modern browser over HTTPS or <code>localhost</code>.
                        </div>
                    ) : (
                        <form className={styles.passkeyStepUpForm} onSubmit={handleRegisterPasskey}>
                            <div className={styles.field}>
                                <label htmlFor="passkey-name-input">Passkey Name</label>
                                <input
                                    id="passkey-name-input"
                                    type="text"
                                    maxLength={64}
                                    placeholder="Passkey label (e.g. MacBook Touch ID, YubiKey 5)"
                                    value={passkeyName}
                                    onChange={(e) => setPasskeyName(e.target.value)}
                                    disabled={addingPasskey}
                                />
                            </div>

                            {!hasLocalPassword && (
                                <div className={styles.infoNote} role="note">
                                    Your account signs in via SSO without a local password. A recent SSO sign-in within the last 10 minutes satisfies step-up verification to enroll a passkey.
                                </div>
                            )}

                            {(hasLocalPassword || user.totp_enabled) && (
                                <div className={hasLocalPassword && user.totp_enabled ? styles.twoCol : undefined}>
                                    {hasLocalPassword && (
                                        <div className={styles.field}>
                                            <label htmlFor="passkey-reg-password">Current Password</label>
                                            <input
                                                id="passkey-reg-password"
                                                type="password"
                                                autoComplete="current-password"
                                                placeholder="••••••••"
                                                value={passkeyRegPassword}
                                                onChange={(e) => setPasskeyRegPassword(e.target.value)}
                                                disabled={addingPasskey}
                                                required
                                            />
                                        </div>
                                    )}

                                    {user.totp_enabled && (
                                        <div className={styles.field}>
                                            <label htmlFor="passkey-reg-totp">2FA Authenticator or Backup Code</label>
                                            <input
                                                id="passkey-reg-totp"
                                                type="text"
                                                inputMode="text"
                                                autoComplete="one-time-code"
                                                placeholder="6-digit code or backup code"
                                                value={passkeyRegTotp}
                                                onChange={(e) => setPasskeyRegTotp(e.target.value)}
                                                disabled={addingPasskey}
                                                required
                                            />
                                        </div>
                                    )}
                                </div>
                            )}

                            {registerPasskeyReauthError && (
                                <StepUpReauthBanner
                                    message={registerPasskeyReauthError}
                                    oidcEnabled={resolvedOidcEnabled}
                                />
                            )}

                            <div className={styles.formActions}>
                                <button
                                    type="submit"
                                    className={styles.primaryBtn}
                                    disabled={addingPasskey}
                                >
                                    {addingPasskey ? 'Waiting for device...' : 'Add passkey'}
                                </button>
                            </div>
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
                                    onClick={() => handleOpenRevokePasskey(pk)}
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
                            <h2 className={styles.cardTitle}>Cryptographic Posture</h2>
                            <code className={styles.monoTag}>0X40V2</code>
                        </div>
                        <p className={styles.cardDesc}>
                            Files are encrypted at rest with per-file AES-256-GCM keys wrapped by versioned server KEKs. Browser-side WebAssembly encryption (PQ Drop-Boxes &amp; local-file <code>#key=</code> links) protects against leaked storage/S3/DB dumps and passive server access; defending against a root-compromised server requires the offline <code>0x40</code> CLI.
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
                            <span className={styles.specHint}>Transport key exchange</span>
                        </dt>
                        <dd className={styles.specMono}>
                            TLS 1.3 X25519MLKEM768 (when terminated via compatible reverse proxy)
                        </dd>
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
                                    onClick={() => void onCopy('0x40 keygen', 'keygen command')}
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
                                <code className={styles.snippetCode}>{RESCUE_CMD}</code>
                                <button
                                    type="button"
                                    className={styles.copyBtnSm}
                                    onClick={() => void onCopy(RESCUE_CMD, 'rescue command')}
                                >
                                    Copy
                                </button>
                            </div>
                            <p className={styles.snippetHint}>
                                For S3 storage, pass <code>--s3</code> instead of <code>--source</code>; for Docker / All-in-One deployments, point <code>--source</code> to your mounted storage volume.
                            </p>
                        </div>
                    </div>
                </div>
            </section>

            {revokeTarget && (
                <div
                    className={styles.modalOverlay}
                    role="presentation"
                    onClick={closeRevokeModal}
                >
                    <div
                        ref={revokeModalRef}
                        className={styles.modalDialog}
                        role="dialog"
                        aria-modal="true"
                        aria-labelledby={revokeTitleId}
                        aria-describedby={revokeDescId}
                        onClick={(e) => e.stopPropagation()}
                    >
                        <div className={styles.modalHeader}>
                            <h3 id={revokeTitleId}>Revoke Passkey</h3>
                            <p id={revokeDescId}>
                                {hasLocalPassword
                                    ? `Confirm your current password${user.totp_enabled ? ' and 2FA code' : ''} to remove “${revokeTarget.name || 'Passkey'}”. You will no longer be able to sign in with this authenticator.`
                                    : `Confirm removal of “${revokeTarget.name || 'Passkey'}”${user.totp_enabled ? ' with your 2FA code' : ''}. You will no longer be able to sign in with this authenticator.`}
                            </p>
                        </div>
                        <form onSubmit={handleConfirmDeletePasskey}>
                            <div className={styles.modalBody}>
                                {hasLocalPassword ? (
                                    <div className={styles.field}>
                                        <label htmlFor="passkey-revoke-password">Current Password</label>
                                        <input
                                            id="passkey-revoke-password"
                                            type="password"
                                            autoComplete="current-password"
                                            placeholder="••••••••"
                                            value={revokePassword}
                                            onChange={(e) => setRevokePassword(e.target.value)}
                                            disabled={revokingPasskeyId !== null}
                                            required
                                        />
                                    </div>
                                ) : (
                                    <div className={styles.infoNote} role="note">
                                        Your account signs in via SSO without a local password. A recent SSO sign-in within the last 10 minutes satisfies step-up verification to revoke a passkey.
                                    </div>
                                )}

                                {user.totp_enabled && (
                                    <div className={styles.field}>
                                        <label htmlFor="passkey-revoke-totp">2FA Authenticator or Backup Code</label>
                                        <input
                                            id="passkey-revoke-totp"
                                            type="text"
                                            inputMode="text"
                                            autoComplete="one-time-code"
                                            placeholder="6-digit code or backup code"
                                            value={revokeTotp}
                                            onChange={(e) => setRevokeTotp(e.target.value)}
                                            disabled={revokingPasskeyId !== null}
                                            required
                                        />
                                    </div>
                                )}

                                {revokePasskeyReauthError && (
                                    <StepUpReauthBanner
                                        message={revokePasskeyReauthError}
                                        oidcEnabled={resolvedOidcEnabled}
                                    />
                                )}
                            </div>
                            <div className={styles.modalFooter}>
                                <button
                                    type="button"
                                    className={styles.secondaryBtn}
                                    onClick={closeRevokeModal}
                                    disabled={revokingPasskeyId !== null}
                                >
                                    Cancel
                                </button>
                                <button
                                    type="submit"
                                    className={styles.dangerGhostOutlinedBtn}
                                    disabled={revokingPasskeyId !== null}
                                >
                                    {revokingPasskeyId !== null ? 'Revoking...' : 'Revoke Passkey'}
                                </button>
                            </div>
                        </form>
                    </div>
                </div>
            )}
            <StepUpModal
                isOpen={twoFaStepUpOpen}
                title="Confirm Password to Enable 2FA"
                description="Enter your current password to generate a new two-factor authentication secret for your account."
                confirmLabel="Continue"
                hasLocalPassword={hasLocalPassword}
                totpEnabled={false}
                includeTotp={false}
                oidcEnabled={resolvedOidcEnabled}
                onConfirm={handleConfirmStart2FA}
                onCancel={() => setTwoFaStepUpOpen(false)}
            />
        </div>
    );
}
