import {
    FORWARD_AUTH_STEP_UP_GUIDANCE,
    OIDC_STEP_UP_URL,
} from '../../utils/stepUpReauth';
import styles from './stepUpModal.module.scss';

export interface StepUpReauthBannerProps {
    message: string;
    oidcEnabled: boolean | null;
}

export default function StepUpReauthBanner({
    message,
    oidcEnabled,
}: StepUpReauthBannerProps) {
    return (
        <div className={styles.reauthAlert} role="alert">
            <p className={styles.errorText}>{message}</p>
            {oidcEnabled === true && (
                <div className={styles.reauthRow}>
                    <a href={OIDC_STEP_UP_URL} className={styles.reauthLink}>
                        Sign in again via SSO
                    </a>
                </div>
            )}
            {oidcEnabled === false && (
                <p className={styles.reauthGuidance}>{FORWARD_AUTH_STEP_UP_GUIDANCE}</p>
            )}
        </div>
    );
}
