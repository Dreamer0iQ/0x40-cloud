import { useState } from 'react';
import { adminService } from '../../services/adminService';
import type { StepUpCredentials, SystemSettings } from '../../types/auth';
import { useAuth } from '../../contexts/useAuth';
import { useToast } from '../../contexts/useToast';
import StepUpModal from '../../elements/stepUpModal/StepUpModal';
import { BYTES_PER_GB, bytesToGBString, extractErrorMessage } from './adminUtils';
import styles from './admin.module.scss';

interface PendingSettingsStepUp {
    title: string;
    description: string;
    confirmLabel: string;
    run: (credentials: StepUpCredentials) => Promise<void>;
}

interface AdminSettingsTabProps {
    settings: SystemSettings;
    onSettingsUpdated: (updated: SystemSettings) => void;
    onUsersRefresh: () => Promise<void>;
}

export default function AdminSettingsTab({
    settings,
    onSettingsUpdated,
    onUsersRefresh,
}: AdminSettingsTabProps) {
    const { user, refreshUser } = useAuth();
    const { addToast } = useToast();

    // Cloud settings form state
    const [disableReg, setDisableReg] = useState(settings.disable_registration);
    const [defaultQuotaGB, setDefaultQuotaGB] = useState(() =>
        bytesToGBString(settings.default_storage_limit)
    );
    const [maxUploadGB, setMaxUploadGB] = useState(() =>
        bytesToGBString(settings.max_upload_size)
    );
    const [trashRetentionDays, setTrashRetentionDays] = useState(() =>
        String(settings.trash_retention_days ?? 30)
    );
    const [maxVersionsPerFile, setMaxVersionsPerFile] = useState(() =>
        String(settings.max_versions_per_file ?? 10)
    );
    const [instanceName, setInstanceName] = useState(settings.instance_name || '0x40 Cloud');
    const [instanceTagline, setInstanceTagline] = useState(settings.instance_tagline || '');
    const [savingSettings, setSavingSettings] = useState(false);

    // Notifications & Alerts form state
    const [webhookUrl, setWebhookUrl] = useState(settings.webhook_url || '');
    const [webhookSecret, setWebhookSecret] = useState('');
    const [clearWebhookSecret, setClearWebhookSecret] = useState(false);
    const [ntfyUrl, setNtfyUrl] = useState(settings.ntfy_url || '');
    const [ntfyTopic, setNtfyTopic] = useState(settings.ntfy_topic || '');
    const [telegramBotToken, setTelegramBotToken] = useState('');
    const [clearTelegramToken, setClearTelegramToken] = useState(false);
    const [telegramChatId, setTelegramChatId] = useState(settings.telegram_chat_id || '');
    const [savingAlerts, setSavingAlerts] = useState(false);
    const [sendingTestAlert, setSendingTestAlert] = useState(false);
    const [pendingStepUp, setPendingStepUp] = useState<PendingSettingsStepUp | null>(null);

    const handleSaveSettings = (e: React.FormEvent) => {
        e.preventDefault();
        const quotaNum = parseFloat(defaultQuotaGB);
        const maxUpNum = parseFloat(maxUploadGB);
        const retentionNum = Number(trashRetentionDays);
        const maxVersionsNum = Number(maxVersionsPerFile);

        if (Number.isNaN(quotaNum) || quotaNum <= 0) {
            addToast('Default user quota must be greater than 0 GB', 'warning');
            return;
        }
        if (Number.isNaN(maxUpNum) || maxUpNum <= 0) {
            addToast('Max upload size must be greater than 0 GB', 'warning');
            return;
        }
        if (!Number.isInteger(retentionNum) || retentionNum < 0) {
            addToast('Trash retention days must be 0 (disabled) or a whole number of days', 'warning');
            return;
        }
        if (!Number.isInteger(maxVersionsNum) || maxVersionsNum < 0) {
            addToast('Max versions per file must be 0 (disabled) or a whole number', 'warning');
            return;
        }

        const settingsPayload = {
            disable_registration: disableReg,
            default_storage_limit: Math.round(quotaNum * BYTES_PER_GB),
            max_upload_size: Math.round(maxUpNum * BYTES_PER_GB),
            trash_retention_days: retentionNum,
            max_versions_per_file: maxVersionsNum,
            instance_name: instanceName.trim() || '0x40 Cloud',
            instance_tagline: instanceTagline.trim(),
        };

        setPendingStepUp({
            title: 'Save Cloud Settings',
            description:
                'Confirm your identity to apply changes to global cloud limits, retention policies, branding, and registration controls.',
            confirmLabel: 'Save Settings',
            run: async (credentials) => {
                try {
                    setSavingSettings(true);
                    const updated = await adminService.updateSettings({
                        ...settingsPayload,
                        ...credentials,
                    });
                    onSettingsUpdated(updated);
                    setDisableReg(updated.disable_registration);
                    setDefaultQuotaGB(bytesToGBString(updated.default_storage_limit));
                    setMaxUploadGB(bytesToGBString(updated.max_upload_size));
                    setTrashRetentionDays(String(updated.trash_retention_days ?? retentionNum));
                    setMaxVersionsPerFile(String(updated.max_versions_per_file ?? maxVersionsNum));
                    setInstanceName(updated.instance_name || '0x40 Cloud');
                    setInstanceTagline(updated.instance_tagline || '');
                    setPendingStepUp(null);
                    await onUsersRefresh();
                    addToast('Cloud settings saved', 'success');
                } finally {
                    setSavingSettings(false);
                }
            },
        });
    };

    const handleSaveAlerts = (e: React.FormEvent) => {
        e.preventDefault();
        const payload: {
            webhook_url: string;
            webhook_secret?: string;
            ntfy_url: string;
            ntfy_topic: string;
            telegram_bot_token?: string;
            telegram_chat_id: string;
        } = {
            webhook_url: webhookUrl.trim(),
            ntfy_url: ntfyUrl.trim(),
            ntfy_topic: ntfyTopic.trim(),
            telegram_chat_id: telegramChatId.trim(),
        };
        if (clearWebhookSecret) {
            payload.webhook_secret = '';
        } else if (webhookSecret.trim()) {
            payload.webhook_secret = webhookSecret.trim();
        }
        if (clearTelegramToken) {
            payload.telegram_bot_token = '';
        } else if (telegramBotToken.trim()) {
            payload.telegram_bot_token = telegramBotToken.trim();
        }

        setPendingStepUp({
            title: 'Save Notification Settings',
            description:
                'Confirm your identity to update outbound Webhook, ntfy, and Telegram alert configuration.',
            confirmLabel: 'Save Alerts',
            run: async (credentials) => {
                try {
                    setSavingAlerts(true);
                    const updated = await adminService.updateSettings({
                        ...payload,
                        ...credentials,
                    });
                    onSettingsUpdated(updated);
                    setWebhookUrl(updated.webhook_url || '');
                    setWebhookSecret('');
                    setClearWebhookSecret(false);
                    setNtfyUrl(updated.ntfy_url || '');
                    setNtfyTopic(updated.ntfy_topic || '');
                    setTelegramBotToken('');
                    setClearTelegramToken(false);
                    setTelegramChatId(updated.telegram_chat_id || '');
                    setPendingStepUp(null);
                    addToast('Notification settings saved', 'success');
                } finally {
                    setSavingAlerts(false);
                }
            },
        });
    };

    const handleSendTestAlert = async () => {
        try {
            setSendingTestAlert(true);
            const res = await adminService.sendTestNotification();
            addToast(res.message || 'Test alert sent across configured channels', 'success');
        } catch (err: unknown) {
            addToast(extractErrorMessage(err, 'Failed to send test alert'), 'error');
        } finally {
            setSendingTestAlert(false);
        }
    };

    return (
        <>
            {/* Cloud Settings */}
            <section className={styles.card}>
                <div className={styles.cardHeader}>
                    <div>
                        <h2>Cloud Settings</h2>
                        <p>Global limits, retention, versioning, instance branding, and registration controls.</p>
                    </div>
                </div>

                <form onSubmit={handleSaveSettings}>
                    <div className={styles.cardBody}>
                        <div className={styles.settingsGrid}>
                            <div className={styles.field}>
                                <label htmlFor="default-quota">Default User Quota (GB)</label>
                                <input
                                    id="default-quota"
                                    type="number"
                                    step="any"
                                    min="0.1"
                                    value={defaultQuotaGB}
                                    onChange={(e) => setDefaultQuotaGB(e.target.value)}
                                    required
                                />
                            </div>

                            <div className={styles.field}>
                                <label htmlFor="max-upload">Max Upload Size (GB)</label>
                                <input
                                    id="max-upload"
                                    type="number"
                                    step="any"
                                    min="0.1"
                                    value={maxUploadGB}
                                    onChange={(e) => setMaxUploadGB(e.target.value)}
                                    required
                                />
                            </div>

                            <div className={styles.field}>
                                <label htmlFor="trash-retention">
                                    Trash Retention Days <span className={styles.fieldHint}>(0 = disabled)</span>
                                </label>
                                <input
                                    id="trash-retention"
                                    type="number"
                                    step="1"
                                    min="0"
                                    value={trashRetentionDays}
                                    onChange={(e) => setTrashRetentionDays(e.target.value)}
                                    required
                                />
                            </div>

                            <div className={styles.field}>
                                <label htmlFor="max-versions">
                                    Max Versions per File <span className={styles.fieldHint}>(0 = disabled)</span>
                                </label>
                                <input
                                    id="max-versions"
                                    type="number"
                                    step="1"
                                    min="0"
                                    value={maxVersionsPerFile}
                                    onChange={(e) => setMaxVersionsPerFile(e.target.value)}
                                    required
                                />
                            </div>
                        </div>

                        <div className={styles.subSection}>
                            <span className={styles.subSectionTitle}>Instance Branding</span>
                            <div className={styles.settingsGrid}>
                                <div className={styles.field}>
                                    <label htmlFor="instance-name">Instance Name</label>
                                    <input
                                        id="instance-name"
                                        type="text"
                                        maxLength={80}
                                        placeholder="0x40 Cloud"
                                        value={instanceName}
                                        onChange={(e) => setInstanceName(e.target.value)}
                                    />
                                </div>

                                <div className={styles.field}>
                                    <label htmlFor="instance-tagline">
                                        Tagline <span className={styles.fieldHint}>(optional)</span>
                                    </label>
                                    <input
                                        id="instance-tagline"
                                        type="text"
                                        maxLength={160}
                                        placeholder="Private encrypted delivery"
                                        value={instanceTagline}
                                        onChange={(e) => setInstanceTagline(e.target.value)}
                                    />
                                </div>
                            </div>
                        </div>

                        <label className={styles.toggleRow}>
                            <div className={styles.toggleInfo}>
                                <span className={styles.toggleTitle}>Disable Registration</span>
                                <span className={styles.toggleDesc}>Block new public sign-ups across the instance</span>
                            </div>
                            <input
                                type="checkbox"
                                checked={disableReg}
                                onChange={(e) => setDisableReg(e.target.checked)}
                                className={styles.toggleInput}
                            />
                            <span className={styles.toggleTrack} />
                        </label>
                    </div>

                    <div className={styles.cardFooter}>
                        <button type="submit" className={styles.primaryBtn} disabled={savingSettings}>
                            {savingSettings ? 'Saving...' : 'Save Settings'}
                        </button>
                    </div>
                </form>
            </section>

            {/* Notifications & Alerts */}
            <section className={styles.card}>
                <div className={styles.cardHeader}>
                    <div>
                        <h2>Notifications &amp; Alerts</h2>
                        <p>Send outbound alerts for share downloads, burn-after-read events, and Drop-Box uploads via Webhook, ntfy, or Telegram.</p>
                    </div>
                </div>

                <form onSubmit={handleSaveAlerts}>
                    <div className={styles.cardBody}>
                        <div className={styles.subSectionFirst}>
                            <span className={styles.subSectionTitle}>Webhook</span>
                            <div className={styles.settingsGrid}>
                                <div className={styles.field}>
                                    <label htmlFor="notify-webhook-url">Webhook URL</label>
                                    <input
                                        id="notify-webhook-url"
                                        type="url"
                                        placeholder="https://hooks.example.com/0x40"
                                        value={webhookUrl}
                                        onChange={(e) => setWebhookUrl(e.target.value)}
                                    />
                                </div>

                                <div className={styles.field}>
                                    <div className={styles.secretLabelRow}>
                                        <label htmlFor="notify-webhook-secret">
                                            Webhook Secret <span className={styles.fieldHint}>(HMAC-SHA256)</span>
                                        </label>
                                        {settings.webhook_secret_configured && !clearWebhookSecret && (
                                            <span className={styles.secretStatusGroup}>
                                                <span className={styles.statusInline}>
                                                    <span className={`${styles.dot} ${styles.dotSuccess}`} />
                                                    Configured
                                                </span>
                                                <button
                                                    type="button"
                                                    className={styles.clearSecretBtn}
                                                    onClick={() => {
                                                        setClearWebhookSecret(true);
                                                        setWebhookSecret('');
                                                    }}
                                                >
                                                    Clear
                                                </button>
                                            </span>
                                        )}
                                    </div>
                                    <input
                                        id="notify-webhook-secret"
                                        type="password"
                                        autoComplete="new-password"
                                        placeholder={
                                            clearWebhookSecret
                                                ? 'Will be cleared on save'
                                                : settings.webhook_secret_configured
                                                  ? 'Leave blank to keep existing secret'
                                                  : 'Optional signing secret'
                                        }
                                        value={webhookSecret}
                                        onChange={(e) => {
                                            setWebhookSecret(e.target.value);
                                            if (e.target.value) setClearWebhookSecret(false);
                                        }}
                                    />
                                </div>
                            </div>
                        </div>

                        <div className={styles.subSection}>
                            <span className={styles.subSectionTitle}>ntfy</span>
                            <div className={styles.settingsGrid}>
                                <div className={styles.field}>
                                    <label htmlFor="notify-ntfy-url">ntfy URL</label>
                                    <input
                                        id="notify-ntfy-url"
                                        type="url"
                                        placeholder="https://ntfy.sh"
                                        value={ntfyUrl}
                                        onChange={(e) => setNtfyUrl(e.target.value)}
                                    />
                                </div>

                                <div className={styles.field}>
                                    <label htmlFor="notify-ntfy-topic">ntfy Topic</label>
                                    <input
                                        id="notify-ntfy-topic"
                                        type="text"
                                        placeholder="my-0x40-alerts"
                                        value={ntfyTopic}
                                        onChange={(e) => setNtfyTopic(e.target.value)}
                                    />
                                </div>
                            </div>
                        </div>

                        <div className={styles.subSection}>
                            <span className={styles.subSectionTitle}>Telegram Bot</span>
                            <div className={styles.settingsGrid}>
                                <div className={styles.field}>
                                    <div className={styles.secretLabelRow}>
                                        <label htmlFor="notify-tg-token">Telegram Bot Token</label>
                                        {settings.telegram_bot_configured && !clearTelegramToken && (
                                            <span className={styles.secretStatusGroup}>
                                                <span className={styles.statusInline}>
                                                    <span className={`${styles.dot} ${styles.dotSuccess}`} />
                                                    Configured
                                                </span>
                                                <button
                                                    type="button"
                                                    className={styles.clearSecretBtn}
                                                    onClick={() => {
                                                        setClearTelegramToken(true);
                                                        setTelegramBotToken('');
                                                    }}
                                                >
                                                    Clear
                                                </button>
                                            </span>
                                        )}
                                    </div>
                                    <input
                                        id="notify-tg-token"
                                        type="password"
                                        autoComplete="new-password"
                                        placeholder={
                                            clearTelegramToken
                                                ? 'Will be cleared on save'
                                                : settings.telegram_bot_configured
                                                  ? 'Leave blank to keep existing token'
                                                  : '123456:ABC-DEF…'
                                        }
                                        value={telegramBotToken}
                                        onChange={(e) => {
                                            setTelegramBotToken(e.target.value);
                                            if (e.target.value) setClearTelegramToken(false);
                                        }}
                                    />
                                </div>

                                <div className={styles.field}>
                                    <label htmlFor="notify-tg-chat">Telegram Chat ID</label>
                                    <input
                                        id="notify-tg-chat"
                                        type="text"
                                        placeholder="-1001234567890"
                                        value={telegramChatId}
                                        onChange={(e) => setTelegramChatId(e.target.value)}
                                    />
                                </div>
                            </div>
                        </div>
                    </div>

                    <div className={styles.cardFooter}>
                        <button
                            type="button"
                            className={styles.secondaryBtn}
                            onClick={() => void handleSendTestAlert()}
                            disabled={sendingTestAlert || savingAlerts}
                        >
                            {sendingTestAlert ? 'Sending...' : 'Send Test Alert'}
                        </button>
                        <button
                            type="submit"
                            className={styles.primaryBtn}
                            disabled={savingAlerts || sendingTestAlert}
                        >
                            {savingAlerts ? 'Saving...' : 'Save Alerts'}
                        </button>
                    </div>
                </form>
            </section>

            <StepUpModal
                isOpen={Boolean(pendingStepUp)}
                title={pendingStepUp?.title ?? ''}
                description={pendingStepUp?.description ?? ''}
                confirmLabel={pendingStepUp?.confirmLabel ?? 'Confirm'}
                hasLocalPassword={user?.has_local_password}
                totpEnabled={user?.totp_enabled}
                onConfirm={async (credentials) => {
                    if (!pendingStepUp) return;
                    await pendingStepUp.run(credentials);
                }}
                onCancel={() => setPendingStepUp(null)}
                onRequires2FA={() => void refreshUser()}
            />
        </>
    );
}
