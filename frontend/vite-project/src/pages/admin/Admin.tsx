import { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import ToolBar from '../../elements/toolBar/toolbar';
import SearchBar from '../../elements/searchBar/searchbar';
import FullPageLoader from '../../elements/FullPageLoader/FullPageLoader';
import { adminService } from '../../services/adminService';
import { fileService } from '../../services/fileService';
import { wasmCrypto } from '../../utils/wasmCrypto';
import type {
    AdminStats,
    AdminUserInfo,
    AuditLogEntry,
    AuditVerifyResponse,
    CryptoStatusResponse,
    JanitorReport,
    ManifestSyncResponse,
    PQKeypairGenerateResponse,
    SystemSettings,
    UserRole,
} from '../../types/auth';
import { useToast } from '../../contexts/useToast';
import { useConfirm } from '../../contexts/confirmContext';
import { useAuth } from '../../contexts/useAuth';
import styles from './admin.module.scss';

type AdminTab = 'overview' | 'crypto' | 'audit';

const BYTES_PER_GB = 1024 * 1024 * 1024;
const AUDIT_PAGE_SIZE = 25;
const RESCUE_CMD = '0x40 rescue --source ./storage --key recovery-kit.txt --out ./restored';
const AUDIT_ACTION_PRESETS = [
    'setup.init',
    'auth.login',
    'auth.login_failed',
    'auth.passkey_register',
    'auth.passkey_login',
    'auth.passkey_delete',
    'auth.oidc_login',
    'auth.forward_login',
    'admin.update_user',
    'admin.delete_user',
    'admin.update_settings',
    'admin.rotate_kek',
    'admin.set_pq_key',
    'file.upload',
    'file.delete',
    'share.create',
    'share.zk_create',
];

function bytesToGBString(bytes: number): string {
    if (!bytes || bytes <= 0) return '0';
    return String(Math.round((bytes / BYTES_PER_GB) * 100) / 100);
}

function extractErrorMessage(err: unknown, fallback: string): string {
    return (
        (err as { response?: { data?: { error?: string } }; message?: string })?.response?.data?.error ||
        (err as { message?: string })?.message ||
        fallback
    );
}

export default function Admin() {
    const navigate = useNavigate();
    const { user: currentUser } = useAuth();
    const { addToast } = useToast();
    const confirm = useConfirm();

    const [activeTab, setActiveTab] = useState<AdminTab>('overview');
    const [stats, setStats] = useState<AdminStats | null>(null);
    const [users, setUsers] = useState<AdminUserInfo[]>([]);
    const [settings, setSettings] = useState<SystemSettings | null>(null);
    const [loading, setLoading] = useState(true);

    // Settings form state
    const [disableReg, setDisableReg] = useState(false);
    const [defaultQuotaGB, setDefaultQuotaGB] = useState('10');
    const [maxUploadGB, setMaxUploadGB] = useState('5');
    const [trashRetentionDays, setTrashRetentionDays] = useState('30');
    const [maxVersionsPerFile, setMaxVersionsPerFile] = useState('10');
    const [instanceName, setInstanceName] = useState('0x40 Cloud');
    const [instanceTagline, setInstanceTagline] = useState('');
    const [savingSettings, setSavingSettings] = useState(false);

    // Notifications & Alerts form state
    const [webhookUrl, setWebhookUrl] = useState('');
    const [webhookSecret, setWebhookSecret] = useState('');
    const [clearWebhookSecret, setClearWebhookSecret] = useState(false);
    const [ntfyUrl, setNtfyUrl] = useState('');
    const [ntfyTopic, setNtfyTopic] = useState('');
    const [telegramBotToken, setTelegramBotToken] = useState('');
    const [clearTelegramToken, setClearTelegramToken] = useState(false);
    const [telegramChatId, setTelegramChatId] = useState('');
    const [savingAlerts, setSavingAlerts] = useState(false);
    const [sendingTestAlert, setSendingTestAlert] = useState(false);

    // Users table state
    const [userFilter, setUserFilter] = useState('');
    const [editingQuotaUserId, setEditingQuotaUserId] = useState<number | null>(null);
    const [editingQuotaGB, setEditingQuotaGB] = useState('');
    const [busyUserId, setBusyUserId] = useState<number | null>(null);

    // Crypto & Maintenance state
    const [cryptoStatus, setCryptoStatus] = useState<CryptoStatusResponse | null>(null);
    const [cryptoLoading, setCryptoLoading] = useState(false);
    const [cryptoError, setCryptoError] = useState<string | null>(null);
    const [rotatingKek, setRotatingKek] = useState(false);

    const [pqPubKeyInput, setPqPubKeyInput] = useState('');
    const [savingPqKey, setSavingPqKey] = useState(false);
    const [generatingPqKey, setGeneratingPqKey] = useState(false);
    const [generatedKeypair, setGeneratedKeypair] = useState<PQKeypairGenerateResponse | null>(null);
    const [syncingManifest, setSyncingManifest] = useState(false);
    const [lastManifestSync, setLastManifestSync] = useState<ManifestSyncResponse | null>(null);

    const [runningJanitor, setRunningJanitor] = useState<'dry' | 'live' | null>(null);
    const [janitorReport, setJanitorReport] = useState<JanitorReport | null>(null);

    // Hash-Chained Audit Log state
    const [auditEntries, setAuditEntries] = useState<AuditLogEntry[]>([]);
    const [auditTotal, setAuditTotal] = useState(0);
    const [auditOffset, setAuditOffset] = useState(0);
    const [auditActionFilter, setAuditActionFilter] = useState('');
    const [auditLoading, setAuditLoading] = useState(false);
    const [auditError, setAuditError] = useState<string | null>(null);
    const [verifyingChain, setVerifyingChain] = useState(false);
    const [auditVerify, setAuditVerify] = useState<AuditVerifyResponse | null>(null);

    const loadCryptoStatus = useCallback(async () => {
        try {
            setCryptoLoading(true);
            setCryptoError(null);
            const status = await adminService.getCryptoStatus();
            setCryptoStatus(status);
            setPqPubKeyInput(status.pq_recovery_public_key || '');
        } catch (err: unknown) {
            console.error('Failed to load crypto status:', err);
            setCryptoError(extractErrorMessage(err, 'Failed to load cryptographic status'));
        } finally {
            setCryptoLoading(false);
        }
    }, []);

    const loadAuditLogs = useCallback(
        async (offset = auditOffset, action = auditActionFilter) => {
            try {
                setAuditLoading(true);
                setAuditError(null);
                const res = await adminService.getAuditLogs({
                    action: action || undefined,
                    limit: AUDIT_PAGE_SIZE,
                    offset,
                });
                setAuditEntries(res.entries);
                setAuditTotal(res.total);
            } catch (err: unknown) {
                console.error('Failed to load audit logs:', err);
                setAuditError(extractErrorMessage(err, 'Failed to load audit log'));
            } finally {
                setAuditLoading(false);
            }
        },
        [auditOffset, auditActionFilter]
    );

    useEffect(() => {
        if (!currentUser) return;
        if (currentUser.role !== 'admin') {
            navigate('/dashboard', { replace: true });
            return;
        }

        const loadAll = async () => {
            try {
                const [statsData, usersData, settingsData] = await Promise.all([
                    adminService.getStats(),
                    adminService.getUsers(),
                    adminService.getSettings(),
                ]);

                setStats(statsData);
                setUsers(usersData);
                setSettings(settingsData);
                setDisableReg(settingsData.disable_registration);
                setDefaultQuotaGB(bytesToGBString(settingsData.default_storage_limit));
                setMaxUploadGB(bytesToGBString(settingsData.max_upload_size));
                setTrashRetentionDays(String(settingsData.trash_retention_days ?? 30));
                setMaxVersionsPerFile(String(settingsData.max_versions_per_file ?? 10));
                setInstanceName(settingsData.instance_name || '0x40 Cloud');
                setInstanceTagline(settingsData.instance_tagline || '');
                setWebhookUrl(settingsData.webhook_url || '');
                setNtfyUrl(settingsData.ntfy_url || '');
                setNtfyTopic(settingsData.ntfy_topic || '');
                setTelegramChatId(settingsData.telegram_chat_id || '');
            } catch (err) {
                console.error('Failed to load admin data:', err);
                addToast('Failed to load admin panel', 'error');
            } finally {
                setLoading(false);
            }
        };

        void loadAll();
    }, [currentUser, navigate, addToast]);

    useEffect(() => {
        if (activeTab !== 'crypto') {
            setGeneratedKeypair(null);
        }
        if (activeTab !== 'overview') {
            setWebhookSecret('');
            setTelegramBotToken('');
        }
        if (activeTab === 'crypto' && !cryptoStatus && !cryptoLoading && !cryptoError) {
            void loadCryptoStatus();
        }
    }, [activeTab, cryptoStatus, cryptoLoading, cryptoError, loadCryptoStatus]);

    useEffect(() => {
        if (activeTab === 'audit') {
            void loadAuditLogs(auditOffset, auditActionFilter);
        }
    }, [activeTab, auditOffset, auditActionFilter, loadAuditLogs]);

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

    const downloadRecoveryKit = (privateKey: string) => {
        const blob = new Blob([`${privateKey}\n`], { type: 'text/plain;charset=utf-8' });
        const url = window.URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = url;
        link.setAttribute('download', 'recovery-kit.txt');
        link.style.display = 'none';
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(() => window.URL.revokeObjectURL(url), 5000);
        addToast('Downloaded recovery-kit.txt', 'success');
    };

    const handleSaveSettings = async (e: React.FormEvent) => {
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

        try {
            setSavingSettings(true);
            const updated = await adminService.updateSettings({
                disable_registration: disableReg,
                default_storage_limit: Math.round(quotaNum * BYTES_PER_GB),
                max_upload_size: Math.round(maxUpNum * BYTES_PER_GB),
                trash_retention_days: retentionNum,
                max_versions_per_file: maxVersionsNum,
                instance_name: instanceName.trim() || '0x40 Cloud',
                instance_tagline: instanceTagline.trim(),
            });
            setSettings(updated);
            setDisableReg(updated.disable_registration);
            setDefaultQuotaGB(bytesToGBString(updated.default_storage_limit));
            setMaxUploadGB(bytesToGBString(updated.max_upload_size));
            setTrashRetentionDays(String(updated.trash_retention_days ?? retentionNum));
            setMaxVersionsPerFile(String(updated.max_versions_per_file ?? maxVersionsNum));
            setInstanceName(updated.instance_name || '0x40 Cloud');
            setInstanceTagline(updated.instance_tagline || '');
            const refreshedUsers = await adminService.getUsers();
            setUsers(refreshedUsers);
            addToast('Cloud settings saved', 'success');
        } catch (err: unknown) {
            addToast(extractErrorMessage(err, 'Failed to save settings'), 'error');
        } finally {
            setSavingSettings(false);
        }
    };

    const handleSaveAlerts = async (e: React.FormEvent) => {
        e.preventDefault();
        try {
            setSavingAlerts(true);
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

            const updated = await adminService.updateSettings(payload);
            setSettings(updated);
            setWebhookUrl(updated.webhook_url || '');
            setWebhookSecret('');
            setClearWebhookSecret(false);
            setNtfyUrl(updated.ntfy_url || '');
            setNtfyTopic(updated.ntfy_topic || '');
            setTelegramBotToken('');
            setClearTelegramToken(false);
            setTelegramChatId(updated.telegram_chat_id || '');
            addToast('Notification settings saved', 'success');
        } catch (err: unknown) {
            addToast(extractErrorMessage(err, 'Failed to save notification settings'), 'error');
        } finally {
            setSavingAlerts(false);
        }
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

    const handleToggleActive = async (target: AdminUserInfo) => {
        try {
            setBusyUserId(target.id);
            const updated = await adminService.updateUser(target.id, {
                is_active: !target.is_active,
            });
            setUsers((prev) => prev.map((u) => (u.id === target.id ? updated : u)));
            addToast(
                `${target.username} ${updated.is_active ? 'activated' : 'disabled'}`,
                'success'
            );
        } catch (err: unknown) {
            addToast(extractErrorMessage(err, 'Failed to update user'), 'error');
        } finally {
            setBusyUserId(null);
        }
    };

    const handleChangeRole = async (target: AdminUserInfo, role: UserRole) => {
        if (target.role === role) return;
        try {
            setBusyUserId(target.id);
            const updated = await adminService.updateUser(target.id, { role });
            setUsers((prev) => prev.map((u) => (u.id === target.id ? updated : u)));
            addToast(`Updated ${target.username} role to ${role}`, 'success');
        } catch (err: unknown) {
            addToast(extractErrorMessage(err, 'Failed to update role'), 'error');
        } finally {
            setBusyUserId(null);
        }
    };

    const startEditQuota = (target: AdminUserInfo) => {
        setEditingQuotaUserId(target.id);
        setEditingQuotaGB(target.storage_limit > 0 ? bytesToGBString(target.storage_limit) : '0');
    };

    const handleSaveQuota = async (target: AdminUserInfo) => {
        const val = parseFloat(editingQuotaGB);
        if (Number.isNaN(val) || val < 0) {
            addToast('Enter 0 for system default, or a positive number of GB', 'warning');
            return;
        }
        try {
            setBusyUserId(target.id);
            const updated = await adminService.updateUser(target.id, {
                storage_limit: val === 0 ? 0 : Math.round(val * BYTES_PER_GB),
            });
            setUsers((prev) => prev.map((u) => (u.id === target.id ? updated : u)));
            setEditingQuotaUserId(null);
            addToast(`Quota updated for ${target.username}`, 'success');
        } catch (err: unknown) {
            addToast(extractErrorMessage(err, 'Failed to update quota'), 'error');
        } finally {
            setBusyUserId(null);
        }
    };

    const handleDeleteUser = async (target: AdminUserInfo) => {
        const confirmed = await confirm({
            title: 'Delete User',
            message: `Permanently delete user "${target.username}" and all their files? This cannot be undone.`,
            confirmLabel: 'Delete User',
            danger: true,
        });
        if (!confirmed) return;

        try {
            setBusyUserId(target.id);
            await adminService.deleteUser(target.id);
            setUsers((prev) => prev.filter((u) => u.id !== target.id));
            const statsData = await adminService.getStats();
            setStats(statsData);
            addToast(`Deleted user "${target.username}"`, 'success');
        } catch (err: unknown) {
            addToast(extractErrorMessage(err, 'Failed to delete user'), 'error');
        } finally {
            setBusyUserId(null);
        }
    };

    const handleRotateKEK = async () => {
        const confirmed = await confirm({
            title: 'Rotate Active File KEK',
            message:
                'Rotate the active File KEK now? New uploads will immediately use the new KEK epoch in O(1) time. Historical KEKs remain stored so existing files stay readable.',
            confirmLabel: 'Rotate KEK',
        });
        if (!confirmed) return;

        try {
            setRotatingKek(true);
            const res = await adminService.rotateKEK();
            addToast(`Rotated active File KEK to epoch #${res.active_kek_id}`, 'success');
            await loadCryptoStatus();
        } catch (err: unknown) {
            addToast(extractErrorMessage(err, 'Failed to rotate File KEK'), 'error');
        } finally {
            setRotatingKek(false);
        }
    };

    const handleSavePQPublicKey = async (e: React.FormEvent) => {
        e.preventDefault();
        const trimmed = pqPubKeyInput.trim();
        if (trimmed && !trimmed.startsWith('0x40_pqpub_')) {
            addToast('PQ recovery public key must start with "0x40_pqpub_"', 'warning');
            return;
        }
        try {
            setSavingPqKey(true);
            const updated = await adminService.setPQRecoveryPublicKey(trimmed);
            setCryptoStatus(updated);
            setPqPubKeyInput(updated.pq_recovery_public_key || '');
            setGeneratedKeypair(null);
            addToast(
                trimmed ? 'PQ recovery public key saved' : 'PQ recovery public key cleared',
                'success'
            );
        } catch (err: unknown) {
            addToast(extractErrorMessage(err, 'Failed to update PQ recovery public key'), 'error');
        } finally {
            setSavingPqKey(false);
        }
    };

    const handleClearPQPublicKey = async () => {
        const confirmed = await confirm({
            title: 'Clear PQ Recovery Key',
            message:
                'Remove the configured PQ recovery public key? Future manifest syncs will be disabled until a new key is set.',
            confirmLabel: 'Clear Key',
            danger: true,
        });
        if (!confirmed) return;

        try {
            setSavingPqKey(true);
            const updated = await adminService.setPQRecoveryPublicKey('');
            setCryptoStatus(updated);
            setPqPubKeyInput('');
            setGeneratedKeypair(null);
            addToast('PQ recovery public key cleared', 'success');
        } catch (err: unknown) {
            addToast(extractErrorMessage(err, 'Failed to clear PQ recovery key'), 'error');
        } finally {
            setSavingPqKey(false);
        }
    };

    const handleGeneratePQKeypair = async () => {
        if (cryptoStatus?.pq_recovery_configured) {
            const confirmed = await confirm({
                title: 'Replace PQ Recovery Keypair',
                message:
                    'A PQ recovery public key is already configured. Generate a new X25519 + ML-KEM-768 keypair locally in your browser and replace the public key on the server? You should sync the manifest after saving the new recovery secret.',
                confirmLabel: 'Replace Keypair',
                danger: true,
            });
            if (!confirmed) return;
        }
        try {
            setGeneratingPqKey(true);
            const localKeypair = await wasmCrypto.generatePQKeypair();
            const updatedStatus = await adminService.setPQRecoveryPublicKey(localKeypair.publicKey);
            setCryptoStatus(updatedStatus);
            setPqPubKeyInput(localKeypair.publicKey);
            setGeneratedKeypair({
                public_key: localKeypair.publicKey,
                private_key: localKeypair.privateKey,
                fingerprint: localKeypair.fingerprint,
            });
            downloadRecoveryKit(localKeypair.privateKey);
            addToast(
                'Generated X25519 + ML-KEM-768 keypair locally in browser — only the public key was sent to the server',
                'success'
            );
        } catch (err: unknown) {
            addToast(extractErrorMessage(err, 'Failed to generate PQ recovery keypair'), 'error');
        } finally {
            setGeneratingPqKey(false);
        }
    };

    const handleVerifyAuditChain = async () => {
        try {
            setVerifyingChain(true);
            const result = await adminService.verifyAuditChain();
            setAuditVerify(result);
            if (result.valid) {
                addToast(`Audit hash chain intact (${result.verified_count} entries verified)`, 'success');
            } else {
                addToast('Audit hash chain verification detected tampering!', 'error');
            }
        } catch (err: unknown) {
            addToast(extractErrorMessage(err, 'Failed to verify audit hash chain'), 'error');
        } finally {
            setVerifyingChain(false);
        }
    };

    const handleSyncManifest = async () => {
        try {
            setSyncingManifest(true);
            const receipt = await adminService.syncManifest();
            setLastManifestSync(receipt);
            addToast(
                `Synced ${receipt.object_key} (${receipt.files_count} files, ${receipt.versions_count} versions)`,
                'success'
            );
            await loadCryptoStatus();
        } catch (err: unknown) {
            addToast(extractErrorMessage(err, 'Failed to sync encrypted manifest'), 'error');
        } finally {
            setSyncingManifest(false);
        }
    };

    const handleRunJanitor = async (dryRun: boolean) => {
        if (!dryRun) {
            const confirmed = await confirm({
                title: 'Run Storage Janitor',
                message:
                    'Expired trash items, orphaned encrypted blobs, and expired shares, tokens, and sessions will be permanently purged.',
                confirmLabel: 'Run Janitor',
                danger: true,
            });
            if (!confirmed) return;
        }
        try {
            setRunningJanitor(dryRun ? 'dry' : 'live');
            const report = await adminService.runJanitor(dryRun);
            setJanitorReport(report);
            addToast(
                dryRun
                    ? `Dry run complete: ${report.orphans_found} orphan(s) found`
                    : `Janitor reclaimed ${fileService.formatFileSize(report.bytes_reclaimed)}`,
                'success'
            );
            if (!dryRun) {
                adminService.getStats().then(setStats).catch(() => {});
            }
        } catch (err: unknown) {
            addToast(extractErrorMessage(err, 'Failed to run storage janitor'), 'error');
        } finally {
            setRunningJanitor(null);
        }
    };

    const filteredUsers = useMemo(() => {
        const q = userFilter.trim().toLowerCase();
        if (!q) return users;
        return users.filter(
            (u) =>
                u.username.toLowerCase().includes(q) ||
                u.email.toLowerCase().includes(q) ||
                u.role.toLowerCase().includes(q)
        );
    }, [users, userFilter]);

    const auditActionOptions = useMemo(() => {
        const set = new Set<string>(AUDIT_ACTION_PRESETS);
        for (const entry of auditEntries) {
            if (entry.action) set.add(entry.action);
        }
        return Array.from(set).sort();
    }, [auditEntries]);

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

    const storageBackendName = stats?.storage_backend?.toLowerCase() === 's3' ? 'S3 Storage' : 'Local Disk';
    const bucketInfo =
        stats?.storage_info && typeof stats.storage_info.bucket === 'string'
            ? stats.storage_info.bucket
            : null;
    const diskSub =
        bucketInfo
            ? `Bucket: ${bucketInfo}`
            : stats && stats.physical_total > 0
                ? `${fileService.formatFileSize(stats.physical_total - stats.physical_free)} / ${fileService.formatFileSize(stats.physical_total)}`
                : 'Encrypted AES-256-GCM';

    const auditStart = auditTotal === 0 ? 0 : auditOffset + 1;
    const auditEnd = Math.min(auditOffset + auditEntries.length, auditTotal);
    const hasPrevAuditPage = auditOffset > 0;
    const hasNextAuditPage = auditOffset + AUDIT_PAGE_SIZE < auditTotal;

    return (
        <div className={styles.wrapper}>
            <ToolBar>
                <SearchBar />
                <div className={styles.container}>
                    <header className={styles.pageHeader}>
                        <h1>Admin Panel</h1>
                        <p>Monitor cloud storage, configure policies, manage users, cryptography, and audit integrity.</p>
                    </header>

                    <div className={styles.tabs} role="tablist" aria-label="Admin sections">
                        <button
                            type="button"
                            role="tab"
                            aria-selected={activeTab === 'overview'}
                            className={`${styles.tabBtn} ${activeTab === 'overview' ? styles.tabActive : ''}`}
                            onClick={() => setActiveTab('overview')}
                        >
                            Overview &amp; Users
                        </button>
                        <button
                            type="button"
                            role="tab"
                            aria-selected={activeTab === 'crypto'}
                            className={`${styles.tabBtn} ${activeTab === 'crypto' ? styles.tabActive : ''}`}
                            onClick={() => setActiveTab('crypto')}
                        >
                            Crypto &amp; Maintenance
                        </button>
                        <button
                            type="button"
                            role="tab"
                            aria-selected={activeTab === 'audit'}
                            className={`${styles.tabBtn} ${activeTab === 'audit' ? styles.tabActive : ''}`}
                            onClick={() => setActiveTab('audit')}
                        >
                            Audit Log
                        </button>
                    </div>

                    {activeTab === 'overview' ? (
                        <div className={styles.stack}>
                            {/* Summary Strip */}
                            {stats && (
                                <div className={styles.summaryStrip}>
                                    <div className={styles.summaryCell}>
                                        <span className={styles.summaryLabel}>Total Users</span>
                                        <span className={styles.summaryValue}>{stats.total_users}</span>
                                        <span className={styles.summarySub}>{stats.active_users} active</span>
                                    </div>
                                    <div className={styles.summaryCell}>
                                        <span className={styles.summaryLabel}>Total Files</span>
                                        <span className={styles.summaryValue}>{stats.total_files}</span>
                                        <span className={styles.summarySub}>Across all accounts</span>
                                    </div>
                                    <div className={styles.summaryCell}>
                                        <span className={styles.summaryLabel}>Storage Used</span>
                                        <span className={styles.summaryValue}>
                                            {fileService.formatFileSize(stats.total_used_bytes)}
                                        </span>
                                        <span className={styles.summarySub}>Plaintext footprint</span>
                                    </div>
                                    <div className={styles.summaryCell}>
                                        <span className={styles.summaryLabel}>Storage Backend</span>
                                        <span className={styles.summaryValue}>{storageBackendName}</span>
                                        <span className={styles.summarySub} title={diskSub}>{diskSub}</span>
                                    </div>
                                </div>
                            )}

                            {/* Cloud Settings */}
                            {settings && (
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
                                                        step="0.5"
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
                                                        step="0.5"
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
                            )}

                            {/* Notifications & Alerts */}
                            {settings && (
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
                            )}

                            {/* Users Table */}
                            <section className={styles.card}>
                                <div className={styles.cardHeader}>
                                    <div>
                                        <div className={styles.titleInline}>
                                            <h2>Users</h2>
                                            <span className={styles.countTag}>{users.length}</span>
                                        </div>
                                        <p>Manage roles, custom storage quotas, and account status.</p>
                                    </div>
                                    <input
                                        type="text"
                                        className={styles.filterInput}
                                        placeholder="Filter users..."
                                        value={userFilter}
                                        onChange={(e) => setUserFilter(e.target.value)}
                                    />
                                </div>

                                <div className={styles.tableWrapper}>
                                    <table className={styles.usersTable}>
                                        <thead>
                                            <tr>
                                                <th>User</th>
                                                <th>Role</th>
                                                <th>2FA</th>
                                                <th>Storage</th>
                                                <th>Status</th>
                                                <th className={styles.alignRight}>Actions</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {filteredUsers.map((u) => {
                                                const isSelf = currentUser?.id === u.id;
                                                const pct =
                                                    u.effective_limit > 0
                                                        ? Math.min(100, Math.round((u.used_bytes / u.effective_limit) * 100))
                                                        : 0;
                                                const isEditingQuota = editingQuotaUserId === u.id;
                                                const isBusy = busyUserId === u.id;

                                                return (
                                                    <tr key={u.id}>
                                                        <td>
                                                            <div className={styles.userCell}>
                                                                <span className={styles.userName}>
                                                                    {u.username}
                                                                    {isSelf && <span className={styles.microTag}>you</span>}
                                                                </span>
                                                                <span className={styles.userEmail}>{u.email}</span>
                                                            </div>
                                                        </td>
                                                        <td>
                                                            <select
                                                                className={styles.roleSelect}
                                                                value={u.role}
                                                                disabled={isSelf || isBusy}
                                                                onChange={(e) => handleChangeRole(u, e.target.value as UserRole)}
                                                            >
                                                                <option value="user">user</option>
                                                                <option value="admin">admin</option>
                                                            </select>
                                                        </td>
                                                        <td>
                                                            <span
                                                                className={`${styles.statusInline} ${!u.totp_enabled ? styles.statusMuted : ''}`}
                                                            >
                                                                <span
                                                                    className={`${styles.dot} ${u.totp_enabled ? styles.dotSuccess : styles.dotHollow}`}
                                                                />
                                                                {u.totp_enabled ? 'Enabled' : 'Off'}
                                                            </span>
                                                        </td>
                                                        <td>
                                                            <div className={styles.quotaCell}>
                                                                <div className={styles.quotaText}>
                                                                    <span>{fileService.formatFileSize(u.used_bytes)}</span>
                                                                    <span className={styles.quotaSep}>/</span>
                                                                    <span className={styles.quotaLimit}>
                                                                        {fileService.formatFileSize(u.effective_limit)}
                                                                    </span>
                                                                </div>
                                                                <div className={styles.miniBar}>
                                                                    <div
                                                                        className={styles.miniBarFill}
                                                                        style={{ width: `${pct}%` }}
                                                                    />
                                                                </div>
                                                                <span className={styles.quotaFiles}>
                                                                    {u.file_count} file{u.file_count !== 1 ? 's' : ''}
                                                                    {u.storage_limit > 0 ? ' · Custom quota' : ''}
                                                                </span>
                                                            </div>
                                                        </td>
                                                        <td>
                                                            <button
                                                                type="button"
                                                                className={`${styles.statusToggle} ${!u.is_active ? styles.statusMuted : ''}`}
                                                                onClick={() => handleToggleActive(u)}
                                                                disabled={isSelf || isBusy}
                                                                title={isSelf ? 'Cannot deactivate yourself' : 'Toggle active status'}
                                                            >
                                                                <span
                                                                    className={`${styles.dot} ${u.is_active ? styles.dotSuccess : styles.dotError}`}
                                                                />
                                                                {u.is_active ? 'Active' : 'Disabled'}
                                                            </button>
                                                        </td>
                                                        <td className={styles.alignRight}>
                                                            {isEditingQuota ? (
                                                                <div className={styles.inlineQuotaEdit}>
                                                                    <input
                                                                        type="number"
                                                                        step="0.5"
                                                                        min="0"
                                                                        value={editingQuotaGB}
                                                                        onChange={(e) => setEditingQuotaGB(e.target.value)}
                                                                        placeholder="GB"
                                                                        title="Quota in GB (0 = system default)"
                                                                    />
                                                                    <button
                                                                        type="button"
                                                                        className={styles.smallPrimaryBtn}
                                                                        onClick={() => handleSaveQuota(u)}
                                                                        disabled={isBusy}
                                                                    >
                                                                        Save
                                                                    </button>
                                                                    <button
                                                                        type="button"
                                                                        className={styles.smallSecondaryBtn}
                                                                        onClick={() => setEditingQuotaUserId(null)}
                                                                        aria-label="Cancel quota edit"
                                                                    >
                                                                        ✕
                                                                    </button>
                                                                </div>
                                                            ) : (
                                                                <div className={styles.rowActions}>
                                                                    <button
                                                                        type="button"
                                                                        className={styles.smallSecondaryBtn}
                                                                        onClick={() => startEditQuota(u)}
                                                                        disabled={isBusy}
                                                                    >
                                                                        Quota
                                                                    </button>
                                                                    {!isSelf && (
                                                                        <button
                                                                            type="button"
                                                                            className={styles.dangerGhostBtn}
                                                                            onClick={() => handleDeleteUser(u)}
                                                                            disabled={isBusy}
                                                                        >
                                                                            Delete
                                                                        </button>
                                                                    )}
                                                                </div>
                                                            )}
                                                        </td>
                                                    </tr>
                                                );
                                            })}
                                            {filteredUsers.length === 0 && (
                                                <tr>
                                                    <td colSpan={6} className={styles.emptyTable}>
                                                        No matching users found.
                                                    </td>
                                                </tr>
                                            )}
                                        </tbody>
                                    </table>
                                </div>
                            </section>
                        </div>
                    ) : activeTab === 'crypto' ? (
                        <div className={styles.stack}>
                            {cryptoLoading && !cryptoStatus ? (
                                <section className={styles.card}>
                                    <div className={styles.stateNote}>Loading cryptographic posture...</div>
                                </section>
                            ) : cryptoError && !cryptoStatus ? (
                                <section className={styles.card}>
                                    <div className={styles.errorBanner}>
                                        <span>{cryptoError}</span>
                                        <button
                                            type="button"
                                            className={styles.secondaryBtn}
                                            onClick={() => void loadCryptoStatus()}
                                        >
                                            Retry
                                        </button>
                                    </div>
                                </section>
                            ) : null}

                            {/* 1. Cryptographic Posture & Key Rotation */}
                            {cryptoStatus && (
                                <section className={styles.card}>
                                    <div className={styles.cardHeader}>
                                        <div>
                                            <h2>Cryptographic Posture &amp; Key Rotation</h2>
                                            <p>
                                                Envelope encryption primitives and instant O(1) active File KEK rotation.
                                            </p>
                                        </div>
                                        <button
                                            type="button"
                                            className={styles.secondaryBtn}
                                            style={{ borderColor: 'rgba(217, 155, 38, 0.4)' }}
                                            onClick={() => void handleRotateKEK()}
                                            disabled={rotatingKek}
                                        >
                                            <span className={`${styles.dot} ${styles.dotWarn}`} aria-hidden="true" />
                                            <span>{rotatingKek ? 'Rotating...' : 'Rotate File KEK'}</span>
                                        </button>
                                    </div>

                                    <dl className={styles.specList}>
                                        <div className={styles.specRow}>
                                            <dt>
                                                <span className={styles.specKey}>Active File KEK</span>
                                                <span className={styles.specHint}>
                                                    {cryptoStatus.total_kek_versions} total version
                                                    {cryptoStatus.total_kek_versions === 1 ? '' : 's'}
                                                </span>
                                            </dt>
                                            <dd className={styles.specMono}>KEK #{cryptoStatus.active_kek_id}</dd>
                                        </div>
                                        <div className={styles.specRow}>
                                            <dt>
                                                <span className={styles.specKey}>At-Rest Encryption</span>
                                                <span className={styles.specHint}>Per-file DEK envelope</span>
                                            </dt>
                                            <dd className={styles.specMono}>{cryptoStatus.at_rest_cipher}</dd>
                                        </div>
                                        <div className={styles.specRow}>
                                            <dt>
                                                <span className={styles.specKey}>Transport TLS</span>
                                                <span className={styles.specHint}>Transport key exchange</span>
                                            </dt>
                                            <dd className={styles.specMono}>{cryptoStatus.tls_pqc_group}</dd>
                                        </div>
                                        <div className={styles.specRow}>
                                            <dt>
                                                <span className={styles.specKey}>Hybrid KEM</span>
                                                <span className={styles.specHint}>Offline PQ Drop-Box &amp; rescue</span>
                                            </dt>
                                            <dd className={styles.specMono}>{cryptoStatus.hybrid_kem}</dd>
                                        </div>
                                    </dl>

                                    <div className={styles.tableSectionDivider}>
                                        <div className={styles.tableWrapper}>
                                            <table className={styles.compactTable}>
                                                <thead>
                                                    <tr>
                                                        <th>Epoch</th>
                                                        <th>Status</th>
                                                        <th>Created</th>
                                                        <th>Rotated</th>
                                                    </tr>
                                                </thead>
                                                <tbody>
                                                    {(cryptoStatus.kek_versions || []).map((k) => (
                                                        <tr key={k.kek_id}>
                                                            <td>
                                                                <code className={styles.monoInline}>#{k.kek_id}</code>
                                                            </td>
                                                            <td>
                                                                <span
                                                                    className={`${styles.statusInline} ${!k.is_active ? styles.statusMuted : ''}`}
                                                                >
                                                                    <span
                                                                        className={`${styles.dot} ${k.is_active ? styles.dotSuccess : styles.dotHollow}`}
                                                                    />
                                                                    {k.is_active ? 'Active' : 'Retired'}
                                                                </span>
                                                            </td>
                                                            <td className={styles.tabularCell}>
                                                                {new Date(k.created_at).toLocaleString()}
                                                            </td>
                                                            <td className={styles.tabularCell}>
                                                                {k.rotated_at
                                                                    ? new Date(k.rotated_at).toLocaleString()
                                                                    : '—'}
                                                            </td>
                                                        </tr>
                                                    ))}
                                                    {(!cryptoStatus.kek_versions ||
                                                        cryptoStatus.kek_versions.length === 0) && (
                                                        <tr>
                                                            <td colSpan={4} className={styles.emptyTable}>
                                                                No KEK epochs recorded yet.
                                                            </td>
                                                        </tr>
                                                    )}
                                                </tbody>
                                            </table>
                                        </div>
                                    </div>
                                </section>
                            )}

                            {/* 2. PQ Disaster Recovery (_0x40/manifest.enc) */}
                            {cryptoStatus && (
                                <section className={styles.card}>
                                    <div className={styles.cardHeader}>
                                        <div>
                                            <div className={styles.titleInline}>
                                                <h2>PQ Disaster Recovery</h2>
                                                <code className={styles.monoTag}>_0x40/manifest.enc</code>
                                                <span
                                                    className={`${styles.statusInline} ${!cryptoStatus.pq_recovery_configured ? styles.statusMuted : ''}`}
                                                >
                                                    <span
                                                        className={`${styles.dot} ${cryptoStatus.pq_recovery_configured ? styles.dotSuccess : styles.dotHollow}`}
                                                    />
                                                    {cryptoStatus.pq_recovery_configured
                                                        ? 'Configured'
                                                        : 'Not configured'}
                                                </span>
                                            </div>
                                            <p>
                                                Seal an encrypted snapshot of file metadata, versions, and KEKs to an
                                                offline X25519 + ML-KEM-768 public key.
                                            </p>
                                        </div>
                                        <button
                                            type="button"
                                            className={styles.primaryBtn}
                                            onClick={() => void handleSyncManifest()}
                                            disabled={!cryptoStatus.pq_recovery_configured || syncingManifest}
                                        >
                                            {syncingManifest ? 'Syncing...' : 'Sync Manifest'}
                                        </button>
                                    </div>

                                    <div className={styles.inlineSpecBar}>
                                        <div className={styles.inlineSpecItem}>
                                            <span className={styles.inlineSpecLabel}>Fingerprint</span>
                                            <code className={styles.inlineSpecMono}>
                                                {cryptoStatus.pq_recovery_fingerprint || '—'}
                                            </code>
                                        </div>
                                        <div className={styles.inlineSpecItem}>
                                            <span className={styles.inlineSpecLabel}>Size</span>
                                            <span className={styles.inlineSpecVal}>
                                                {cryptoStatus.manifest_exists
                                                    ? fileService.formatFileSize(cryptoStatus.manifest_size)
                                                    : 'Not synced'}
                                            </span>
                                        </div>
                                        <div className={styles.inlineSpecItem}>
                                            <span className={styles.inlineSpecLabel}>Last synced</span>
                                            <span className={styles.inlineSpecVal}>
                                                {cryptoStatus.manifest_updated_at
                                                    ? new Date(cryptoStatus.manifest_updated_at).toLocaleString()
                                                    : 'Never'}
                                            </span>
                                        </div>
                                    </div>

                                    <div className={styles.cardBody}>
                                        {lastManifestSync && (
                                            <div className={styles.syncReceipt}>
                                                <span className={`${styles.dot} ${styles.dotSuccess}`} />
                                                <span>
                                                    Synced <code className={styles.monoInline}>{lastManifestSync.object_key}</code>{' '}
                                                    ({fileService.formatFileSize(lastManifestSync.size)}) —{' '}
                                                    {lastManifestSync.files_count} files, {lastManifestSync.versions_count}{' '}
                                                    versions, {lastManifestSync.keks_count} KEKs · fp:
                                                    <code className={styles.monoInline}>{lastManifestSync.fingerprint}</code>
                                                </span>
                                            </div>
                                        )}

                                        {generatedKeypair && (
                                            <div className={styles.secretRevealBox}>
                                                <div className={styles.secretRevealHeader}>
                                                    <div className={styles.titleInline}>
                                                        <span className={styles.secretRevealTitle}>
                                                            One-Time Recovery Private Key
                                                        </span>
                                                        <code className={styles.monoTag}>
                                                            fp:{generatedKeypair.fingerprint}
                                                        </code>
                                                    </div>
                                                    <button
                                                        type="button"
                                                        className={styles.smallSecondaryBtn}
                                                        onClick={() => setGeneratedKeypair(null)}
                                                    >
                                                        I&apos;ve Saved It
                                                    </button>
                                                </div>
                                                <div className={styles.wasmLocalBadge}>
                                                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                                        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                                                    </svg>
                                                    <span>
                                                        Generated locally in your browser via WebAssembly — private key never touches the server.
                                                    </span>
                                                </div>
                                                <p className={styles.secretWarn}>
                                                    Store this private key offline right now. Only the public key (<code>0x40_pqpub_...</code>) was uploaded to the server — this secret will never be shown again.
                                                </p>
                                                <code className={styles.secretCodeBlock}>
                                                    {generatedKeypair.private_key}
                                                </code>
                                                <div className={styles.inlineActions}>
                                                    <button
                                                        type="button"
                                                        className={styles.primaryBtn}
                                                        onClick={() =>
                                                            void copyText(
                                                                generatedKeypair.private_key,
                                                                'Recovery private key'
                                                            )
                                                        }
                                                    >
                                                        Copy Secret
                                                    </button>
                                                    <button
                                                        type="button"
                                                        className={styles.secondaryBtn}
                                                        onClick={() =>
                                                            downloadRecoveryKit(generatedKeypair.private_key)
                                                        }
                                                    >
                                                        Download recovery-kit.txt
                                                    </button>
                                                </div>
                                            </div>
                                        )}

                                        <form className={styles.pqKeyForm} onSubmit={handleSavePQPublicKey}>
                                            <div className={styles.field}>
                                                <label htmlFor="pq-recovery-pub">
                                                    Offline PQ Public Key <span className={styles.fieldHintMono}>0x40_pqpub_...</span>
                                                </label>
                                                <textarea
                                                    id="pq-recovery-pub"
                                                    className={styles.monoTextarea}
                                                    rows={3}
                                                    spellCheck={false}
                                                    placeholder="Paste offline-generated 0x40_pqpub_... public key, or click Generate PQ Keypair"
                                                    value={pqPubKeyInput}
                                                    onChange={(e) => setPqPubKeyInput(e.target.value)}
                                                />
                                            </div>
                                            <div className={styles.inlineActions}>
                                                <button
                                                    type="submit"
                                                    className={styles.primaryBtn}
                                                    disabled={savingPqKey || generatingPqKey}
                                                >
                                                    {savingPqKey ? 'Saving...' : 'Save Key'}
                                                </button>
                                                <button
                                                    type="button"
                                                    className={styles.secondaryBtn}
                                                    onClick={() => void handleGeneratePQKeypair()}
                                                    disabled={generatingPqKey || savingPqKey}
                                                >
                                                    {generatingPqKey ? 'Generating in browser...' : 'Generate PQ Keypair'}
                                                </button>
                                                {cryptoStatus.pq_recovery_configured && (
                                                    <button
                                                        type="button"
                                                        className={styles.dangerGhostBtnMd}
                                                        onClick={() => void handleClearPQPublicKey()}
                                                        disabled={savingPqKey || generatingPqKey}
                                                    >
                                                        Clear
                                                    </button>
                                                )}
                                            </div>
                                        </form>
                                    </div>

                                    <div className={styles.commandBar}>
                                        <span className={styles.commandLabel}>Offline Disaster Recovery Command</span>
                                        <div className={styles.commandRow}>
                                            <code className={styles.commandCode}>{RESCUE_CMD}</code>
                                            <button
                                                type="button"
                                                className={styles.smallSecondaryBtn}
                                                onClick={() => void copyText(RESCUE_CMD, 'Rescue command')}
                                            >
                                                Copy
                                            </button>
                                        </div>
                                    </div>
                                </section>
                            )}

                            {/* 3. Storage Janitor & Orphan GC */}
                            <section className={styles.card}>
                                <div className={styles.cardHeader}>
                                    <div>
                                        <h2>Storage Janitor &amp; Orphan GC</h2>
                                        <p>
                                            Purge expired trash files, reclaim orphaned storage blobs, and clean expired
                                            shares, tokens, and sessions.
                                        </p>
                                    </div>
                                    <div className={styles.inlineActions}>
                                        <button
                                            type="button"
                                            className={styles.secondaryBtn}
                                            onClick={() => void handleRunJanitor(true)}
                                            disabled={runningJanitor !== null}
                                        >
                                            {runningJanitor === 'dry' ? 'Scanning...' : 'Dry Run'}
                                        </button>
                                        <button
                                            type="button"
                                            className={styles.primaryBtn}
                                            onClick={() => void handleRunJanitor(false)}
                                            disabled={runningJanitor !== null}
                                        >
                                            {runningJanitor === 'live' ? 'Running...' : 'Run Janitor'}
                                        </button>
                                    </div>
                                </div>

                                {janitorReport ? (
                                    <div className={styles.reportSection}>
                                        <div className={styles.reportBar}>
                                            <span className={styles.statusInline}>
                                                <span
                                                    className={`${styles.dot} ${janitorReport.dry_run ? styles.dotWarn : styles.dotSuccess}`}
                                                />
                                                {janitorReport.dry_run ? 'Dry Run Preview' : 'Executed'}
                                            </span>
                                            <span className={styles.reportMeta}>
                                                Ran {new Date(janitorReport.ran_at).toLocaleString()} ·{' '}
                                                {janitorReport.duration_ms} ms
                                            </span>
                                        </div>

                                        <dl className={styles.specList}>
                                            <div className={styles.specRow}>
                                                <dt>
                                                    <span className={styles.specKey}>Trashed Purged</span>
                                                </dt>
                                                <dd className={styles.specMono}>{janitorReport.trashed_purged}</dd>
                                            </div>
                                            <div className={styles.specRow}>
                                                <dt>
                                                    <span className={styles.specKey}>Orphans Found</span>
                                                </dt>
                                                <dd className={styles.specMono}>{janitorReport.orphans_found}</dd>
                                            </div>
                                            <div className={styles.specRow}>
                                                <dt>
                                                    <span className={styles.specKey}>Orphans Deleted</span>
                                                </dt>
                                                <dd className={styles.specMono}>{janitorReport.orphans_deleted}</dd>
                                            </div>
                                            <div className={styles.specRow}>
                                                <dt>
                                                    <span className={styles.specKey}>Bytes Reclaimed</span>
                                                </dt>
                                                <dd className={styles.specMono}>
                                                    {fileService.formatFileSize(janitorReport.bytes_reclaimed)}
                                                </dd>
                                            </div>
                                            <div className={styles.specRow}>
                                                <dt>
                                                    <span className={styles.specKey}>Expired Shares</span>
                                                </dt>
                                                <dd className={styles.specMono}>
                                                    {janitorReport.expired_shares_deleted}
                                                </dd>
                                            </div>
                                            <div className={styles.specRow}>
                                                <dt>
                                                    <span className={styles.specKey}>Expired Tokens / Sessions</span>
                                                </dt>
                                                <dd className={styles.specMono}>
                                                    {janitorReport.expired_tokens_deleted} /{' '}
                                                    {janitorReport.expired_sessions_deleted}
                                                </dd>
                                            </div>
                                        </dl>
                                    </div>
                                ) : (
                                    <div className={styles.stateNote}>
                                        Run a dry-run preview to inspect reclaimable blobs before purging.
                                    </div>
                                )}
                            </section>
                        </div>
                    ) : (
                        <div className={styles.stack}>
                            <section className={styles.card}>
                                <div className={styles.cardHeader}>
                                    <div>
                                        <div className={styles.titleInline}>
                                            <h2>Audit Log</h2>
                                            <span className={styles.countTag}>{auditTotal}</span>
                                        </div>
                                        <p>
                                            Append-only SHA-256 hash-chained log of authentication, file, and administrative events.
                                        </p>
                                    </div>

                                    <div className={styles.auditControls}>
                                        <select
                                            className={styles.auditFilterSelect}
                                            value={auditActionFilter}
                                            aria-label="Filter by audit action"
                                            onChange={(e) => {
                                                setAuditActionFilter(e.target.value);
                                                setAuditOffset(0);
                                            }}
                                        >
                                            <option value="">All actions</option>
                                            {auditActionOptions.map((act) => (
                                                <option key={act} value={act}>
                                                    {act}
                                                </option>
                                            ))}
                                        </select>

                                        <button
                                            type="button"
                                            className={styles.secondaryBtn}
                                            onClick={() => void loadAuditLogs(auditOffset, auditActionFilter)}
                                            disabled={auditLoading}
                                        >
                                            {auditLoading ? 'Loading...' : 'Refresh'}
                                        </button>

                                        <button
                                            type="button"
                                            className={styles.primaryBtn}
                                            onClick={() => void handleVerifyAuditChain()}
                                            disabled={verifyingChain}
                                        >
                                            {verifyingChain ? 'Verifying...' : 'Verify hash chain'}
                                        </button>
                                    </div>
                                </div>

                                {auditVerify && (
                                    <div
                                        className={
                                            auditVerify.valid
                                                ? styles.auditVerifyValid
                                                : styles.auditVerifyInvalid
                                        }
                                        role="status"
                                    >
                                        <div className={styles.auditVerifyLeft}>
                                            <span
                                                className={`${styles.dot} ${auditVerify.valid ? styles.dotSuccess : styles.dotError}`}
                                                aria-hidden="true"
                                            />
                                            {auditVerify.valid ? (
                                                <span>
                                                    Hash chain intact · {auditVerify.verified_count}{' '}
                                                    {auditVerify.verified_count === 1 ? 'entry' : 'entries'} verified
                                                </span>
                                            ) : (
                                                <span>
                                                    Hash chain tamper warning
                                                    {auditVerify.broken_at_id ? ` at entry #${auditVerify.broken_at_id}` : ''}
                                                    {auditVerify.reason || auditVerify.error
                                                        ? ` — ${auditVerify.reason || auditVerify.error}`
                                                        : ''}
                                                </span>
                                            )}
                                        </div>
                                        {auditVerify.valid && auditVerify.head_hash && (
                                            <code className={styles.auditHeadHash} title={auditVerify.head_hash}>
                                                Head: {auditVerify.head_hash.slice(0, 16)}…
                                            </code>
                                        )}
                                    </div>
                                )}

                                {auditError ? (
                                    <div className={styles.errorBanner}>
                                        <span>{auditError}</span>
                                        <button
                                            type="button"
                                            className={styles.secondaryBtn}
                                            onClick={() => void loadAuditLogs(auditOffset, auditActionFilter)}
                                        >
                                            Retry
                                        </button>
                                    </div>
                                ) : (
                                    <div className={styles.tableWrapper}>
                                        <table className={styles.compactTable}>
                                            <thead>
                                                <tr>
                                                    <th>Timestamp</th>
                                                    <th>Actor</th>
                                                    <th>Action</th>
                                                    <th>Target</th>
                                                    <th>IP Address</th>
                                                    <th className={styles.alignRight}>Entry Hash</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {auditLoading && auditEntries.length === 0 ? (
                                                    <tr>
                                                        <td colSpan={6} className={styles.emptyTable}>
                                                            Loading audit entries...
                                                        </td>
                                                    </tr>
                                                ) : auditEntries.length === 0 ? (
                                                    <tr>
                                                        <td colSpan={6} className={styles.emptyTable}>
                                                            No audit events recorded
                                                            {auditActionFilter ? ` for "${auditActionFilter}"` : ''}.
                                                        </td>
                                                    </tr>
                                                ) : (
                                                    auditEntries.map((entry) => (
                                                        <tr key={entry.id}>
                                                            <td className={styles.tabularCell}>
                                                                {new Date(entry.created_at).toLocaleString()}
                                                            </td>
                                                            <td>
                                                                <span className={styles.userName}>
                                                                    {entry.actor_username ||
                                                                        (entry.actor_id ? `user #${entry.actor_id}` : 'system')}
                                                                </span>
                                                            </td>
                                                            <td>
                                                                <code className={styles.monoTag}>{entry.action}</code>
                                                            </td>
                                                            <td>
                                                                <div
                                                                    className={styles.auditTargetCell}
                                                                    title={entry.target || ''}
                                                                >
                                                                    {entry.target || '—'}
                                                                </div>
                                                            </td>
                                                            <td className={styles.tabularCell}>
                                                                <code className={styles.monoInline}>
                                                                    {entry.ip_address || '—'}
                                                                </code>
                                                            </td>
                                                            <td className={styles.alignRight}>
                                                                <button
                                                                    type="button"
                                                                    className={styles.hashCopyBtn}
                                                                    title={`Click to copy full hash: ${entry.entry_hash}`}
                                                                    onClick={() =>
                                                                        void copyText(entry.entry_hash, 'Entry hash')
                                                                    }
                                                                >
                                                                    {entry.entry_hash.slice(0, 14)}…
                                                                </button>
                                                            </td>
                                                        </tr>
                                                    ))
                                                )}
                                            </tbody>
                                        </table>
                                    </div>
                                )}

                                <div className={styles.paginationBar}>
                                    <span className={styles.paginationInfo}>
                                        {auditTotal === 0
                                            ? '0 entries'
                                            : `Showing ${auditStart}–${auditEnd} of ${auditTotal} entries`}
                                    </span>
                                    <div className={styles.inlineActions}>
                                        <button
                                            type="button"
                                            className={styles.smallSecondaryBtn}
                                            disabled={!hasPrevAuditPage || auditLoading}
                                            onClick={() =>
                                                setAuditOffset((prev) => Math.max(0, prev - AUDIT_PAGE_SIZE))
                                            }
                                        >
                                            Previous
                                        </button>
                                        <button
                                            type="button"
                                            className={styles.smallSecondaryBtn}
                                            disabled={!hasNextAuditPage || auditLoading}
                                            onClick={() => setAuditOffset((prev) => prev + AUDIT_PAGE_SIZE)}
                                        >
                                            Next
                                        </button>
                                    </div>
                                </div>
                            </section>
                        </div>
                    )}
                </div>
            </ToolBar>
        </div>
    );
}

