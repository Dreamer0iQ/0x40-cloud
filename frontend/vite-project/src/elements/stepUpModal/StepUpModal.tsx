import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { useDialogA11y } from '../../hooks/useDialogA11y';
import { useOidcEnabled, usePasskeyStepUpAvailable } from '../../hooks/useOidcEnabled';
import { authService } from '../../services/authService';
import type { StepUpCredentials } from '../../types/auth';
import {
    buildOidcStepUpUrl,
    extractStepUpReauthError,
    FORWARD_AUTH_STEP_UP_GUIDANCE,
    isStepUpUnlockActive,
} from '../../utils/stepUpReauth';
import styles from './stepUpModal.module.scss';

export interface StepUpModalProps {
    isOpen: boolean;
    title: string;
    description: string;
    confirmLabel?: string;
    danger?: boolean;
    /** Whether the account has a local password. Defaults to true when omitted. */
    hasLocalPassword?: boolean;
    /** Whether TOTP 2FA is enabled on the account. */
    totpEnabled?: boolean;
    /** Whether to request a 2FA code when `totpEnabled` is true (default: true). */
    includeTotp?: boolean;
    /** Optional pre-fetched OIDC availability flag from `/api/auth/providers`. */
    oidcEnabled?: boolean | null;
    /** Optional pre-fetched passkey availability flag for current user. */
    hasPasskeys?: boolean;
    /** Optional admin temporary unlock ISO timestamp. */
    stepUpUnlockUntil?: string | null;
    /** Runs the step-up protected action. Rejection displays inline error and keeps modal open. */
    onConfirm: (credentials: StepUpCredentials) => Promise<void>;
    onCancel: () => void;
    /** Invoked if the backend replies with `{ requires_2fa: true }`. */
    onRequires2FA?: () => void;
}

function extractStepUpError(err: unknown): {
    message: string;
    requires2FA: boolean;
    requiresReauth: boolean;
} {
    const errObj = err as {
        response?: {
            status?: number;
            data?: { error?: string; requires_2fa?: boolean; requires_reauth?: boolean };
        };
        message?: string;
    };
    const data = errObj?.response?.data;
    const reauth = extractStepUpReauthError(
        err,
        errObj?.message || 'Verification failed. Please check your credentials and try again.'
    );
    return {
        message: reauth.message,
        requires2FA: Boolean(data?.requires_2fa),
        requiresReauth: reauth.isReauthRequired,
    };
}

export default function StepUpModal({
    isOpen,
    title,
    description,
    confirmLabel = 'Confirm',
    danger = false,
    hasLocalPassword = true,
    totpEnabled = false,
    includeTotp = true,
    oidcEnabled,
    hasPasskeys,
    stepUpUnlockUntil,
    onConfirm,
    onCancel,
    onRequires2FA,
}: StepUpModalProps) {
    const titleId = useId();
    const descId = useId();
    const passwordInputId = useId();
    const totpInputId = useId();
    const modalRef = useRef<HTMLDivElement>(null);

    const [password, setPassword] = useState('');
    const [totpCode, setTotpCode] = useState('');
    const [submitting, setSubmitting] = useState(false);
    const [verifyingPasskey, setVerifyingPasskey] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [forcedTotp, setForcedTotp] = useState(false);
    const [requiresReauth, setRequiresReauth] = useState(false);

    const requiresPassword = hasLocalPassword !== false;
    const requiresTotp = includeTotp && (totpEnabled || forcedTotp);
    const resolvedOidcEnabled = useOidcEnabled(
        oidcEnabled,
        isOpen && !requiresPassword && requiresReauth
    );
    const canUsePasskey = usePasskeyStepUpAvailable(
        isOpen && !requiresPassword && requiresReauth,
        hasPasskeys
    );
    const effectiveUnlockUntil =
        stepUpUnlockUntil !== undefined
            ? stepUpUnlockUntil
            : typeof authService.getCachedUser === 'function'
              ? authService.getCachedUser()?.step_up_unlock_until
              : null;
    const unlockActive = !requiresPassword && isStepUpUnlockActive(effectiveUnlockUntil);

    useEffect(() => {
        if (!isOpen) {
            setPassword('');
            setTotpCode('');
            setError(null);
            setForcedTotp(false);
            setRequiresReauth(false);
            setSubmitting(false);
            setVerifyingPasskey(false);
        }
    }, [isOpen]);

    const handleClose = useCallback(() => {
        if (submitting || verifyingPasskey) return;
        setPassword('');
        setTotpCode('');
        setError(null);
        setForcedTotp(false);
        setRequiresReauth(false);
        onCancel();
    }, [submitting, verifyingPasskey, onCancel]);

    useDialogA11y({
        isOpen,
        containerRef: modalRef,
        onClose: handleClose,
        closeOnEscape: !submitting && !verifyingPasskey,
    });

    if (!isOpen) return null;

    const executeConfirm = async () => {
        if (submitting || verifyingPasskey) return;

        if (requiresPassword && !password) {
            setError('Enter your current password to continue.');
            return;
        }
        const trimmedTotp = totpCode.trim();
        if (requiresTotp && !trimmedTotp) {
            setError('Enter your 2FA authenticator or backup code to continue.');
            return;
        }

        const credentials: StepUpCredentials = {
            ...(requiresPassword ? { current_password: password } : {}),
            ...(requiresTotp ? { totp_code: trimmedTotp } : {}),
        };

        try {
            setSubmitting(true);
            setError(null);
            setRequiresReauth(false);
            await onConfirm(credentials);
            setPassword('');
            setTotpCode('');
            setForcedTotp(false);
            setRequiresReauth(false);
        } catch (err: unknown) {
            const parsed = extractStepUpError(err);
            if (parsed.requires2FA && includeTotp) {
                setForcedTotp(true);
                onRequires2FA?.();
            }
            if (parsed.requiresReauth) {
                setRequiresReauth(true);
            }
            setError(parsed.message);
        } finally {
            setSubmitting(false);
        }
    };

    const handleSubmit = async (e: React.FormEvent) => {
        e.preventDefault();
        await executeConfirm();
    };

    const handlePasskeyStepUp = async () => {
        if (verifyingPasskey || submitting) return;
        try {
            setVerifyingPasskey(true);
            setError(null);
            await authService.verifyStepUpWithPasskey();
            setRequiresReauth(false);
            if (!requiresTotp || totpCode.trim()) {
                await onConfirm({
                    ...(requiresTotp && totpCode.trim() ? { totp_code: totpCode.trim() } : {}),
                });
            }
        } catch (err: unknown) {
            const parsed = extractStepUpError(err);
            setError(parsed.message || 'Passkey step-up verification failed.');
        } finally {
            setVerifyingPasskey(false);
        }
    };

    return (
        <div className={styles.overlay} role="presentation" onClick={handleClose}>
            <div
                ref={modalRef}
                className={styles.modal}
                role="dialog"
                aria-modal="true"
                aria-labelledby={titleId}
                aria-describedby={descId}
                onClick={(e) => e.stopPropagation()}
            >
                <div className={styles.header}>
                    <div className={styles.titleRow}>
                        {danger && <span className={styles.dangerDot} aria-hidden="true" />}
                        <h2 id={titleId} className={styles.title}>
                            {title}
                        </h2>
                    </div>
                    <p id={descId} className={styles.description}>
                        {description}
                    </p>
                </div>

                <form onSubmit={(e) => void handleSubmit(e)}>
                    <div className={styles.body}>
                        {requiresPassword ? (
                            <div className={styles.field}>
                                <label htmlFor={passwordInputId}>Current Password</label>
                                <input
                                    id={passwordInputId}
                                    type="password"
                                    autoComplete="current-password"
                                    placeholder="••••••••"
                                    value={password}
                                    onChange={(e) => setPassword(e.target.value)}
                                    disabled={submitting || verifyingPasskey}
                                    required
                                />
                            </div>
                        ) : unlockActive ? (
                            <div className={styles.ssoNote} role="note">
                                Temporary administrator step-up unlock active until{' '}
                                {new Date(effectiveUnlockUntil!).toLocaleTimeString()}.
                            </div>
                        ) : (
                            <div className={styles.ssoNote} role="note">
                                Your account signs in via SSO without a local password. A recent SSO sign-in within the last 10 minutes satisfies step-up verification.
                            </div>
                        )}

                        {requiresTotp && (
                            <div className={styles.field}>
                                <label htmlFor={totpInputId}>2FA Authenticator or Backup Code</label>
                                <input
                                    id={totpInputId}
                                    type="text"
                                    inputMode="text"
                                    autoComplete="one-time-code"
                                    placeholder="6-digit code or backup code"
                                    value={totpCode}
                                    onChange={(e) => setTotpCode(e.target.value)}
                                    disabled={submitting || verifyingPasskey}
                                    required
                                />
                            </div>
                        )}

                        {error && (
                            <div className={styles.errorBanner} role="alert">
                                <p className={styles.errorText}>{error}</p>
                                {requiresReauth && !requiresPassword && resolvedOidcEnabled === false && (
                                    <p className={styles.reauthGuidance}>
                                        {FORWARD_AUTH_STEP_UP_GUIDANCE}
                                    </p>
                                )}
                            </div>
                        )}

                        {requiresReauth && !requiresPassword && (canUsePasskey || resolvedOidcEnabled === true) && (
                            <div className={styles.reauthRow}>
                                {canUsePasskey && (
                                    <button
                                        type="button"
                                        className={styles.reauthLink}
                                        onClick={() => void handlePasskeyStepUp()}
                                        disabled={verifyingPasskey || submitting}
                                    >
                                        {verifyingPasskey ? 'Verifying passkey...' : 'Verify with Passkey'}
                                    </button>
                                )}
                                {resolvedOidcEnabled === true && (
                                    <a href={buildOidcStepUpUrl()} className={styles.reauthLink}>
                                        Sign in again via SSO
                                    </a>
                                )}
                            </div>
                        )}
                    </div>

                    <div className={styles.footer}>
                        <button
                            type="button"
                            className={styles.cancelBtn}
                            onClick={handleClose}
                            disabled={submitting || verifyingPasskey}
                        >
                            Cancel
                        </button>
                        <button
                            type="submit"
                            className={`${styles.confirmBtn} ${danger ? styles.danger : ''}`}
                            disabled={submitting || verifyingPasskey}
                        >
                            {submitting ? 'Verifying...' : confirmLabel}
                        </button>
                    </div>
                </form>
            </div>
        </div>
    );
}
