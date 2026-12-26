import { useState } from 'react';
import { usePasskeyStepUpAvailable } from '../../hooks/useOidcEnabled';
import { authService } from '../../services/authService';
import {
    buildOidcStepUpUrl,
    FORWARD_AUTH_STEP_UP_GUIDANCE,
} from '../../utils/stepUpReauth';
import styles from './stepUpModal.module.scss';

export interface StepUpReauthBannerProps {
    message: string;
    oidcEnabled: boolean | null;
    hasPasskeys?: boolean;
    onPasskeyVerified?: () => void;
}

export default function StepUpReauthBanner({
    message,
    oidcEnabled,
    hasPasskeys,
    onPasskeyVerified,
}: StepUpReauthBannerProps) {
    const canUsePasskey = usePasskeyStepUpAvailable(true, hasPasskeys);
    const [verifyingPasskey, setVerifyingPasskey] = useState(false);
    const [passkeyError, setPasskeyError] = useState<string | null>(null);
    const [passkeyDone, setPasskeyDone] = useState(false);

    const handleVerifyPasskey = async () => {
        if (verifyingPasskey) return;
        try {
            setVerifyingPasskey(true);
            setPasskeyError(null);
            await authService.verifyStepUpWithPasskey();
            setPasskeyDone(true);
            onPasskeyVerified?.();
        } catch (err: unknown) {
            const msg =
                (err as { response?: { data?: { error?: string } }; message?: string })
                    ?.response?.data?.error ||
                (err instanceof Error ? err.message : 'Passkey step-up verification failed.');
            setPasskeyError(msg);
        } finally {
            setVerifyingPasskey(false);
        }
    };

    return (
        <div className={styles.reauthAlert} role="alert">
            <p className={styles.errorText}>{message}</p>
            {passkeyError && <p className={styles.errorText}>{passkeyError}</p>}
            {passkeyDone && (
                <p className={styles.reauthGuidance}>
                    Passkey verified for 10 minutes — submit again to complete this action.
                </p>
            )}
            {(canUsePasskey || oidcEnabled === true) && (
                <div className={styles.reauthRow}>
                    {canUsePasskey && (
                        <button
                            type="button"
                            className={styles.reauthLink}
                            onClick={() => void handleVerifyPasskey()}
                            disabled={verifyingPasskey}
                        >
                            {verifyingPasskey ? 'Verifying passkey...' : 'Verify with Passkey'}
                        </button>
                    )}
                    {oidcEnabled === true && (
                        <a href={buildOidcStepUpUrl()} className={styles.reauthLink}>
                            Sign in again via SSO
                        </a>
                    )}
                </div>
            )}
            {oidcEnabled === false && (
                <p className={styles.reauthGuidance}>{FORWARD_AUTH_STEP_UP_GUIDANCE}</p>
            )}
        </div>
    );
}
