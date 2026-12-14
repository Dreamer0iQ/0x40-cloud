import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import FullPageLoader from '../../elements/FullPageLoader/FullPageLoader';
import { adminService } from '../../services/adminService';
import { fileService } from '../../services/fileService';
import type { AdminStats, AdminUserInfo, SystemSettings } from '../../types/auth';
import { copyTextToClipboard } from '../../utils/clipboard';
import { useToast } from '../../contexts/useToast';
import { useAuth } from '../../contexts/useAuth';
import AdminSettingsTab from './AdminSettingsTab';
import AdminUsersTab from './AdminUsersTab';
import AdminCryptoTab from './AdminCryptoTab';
import AdminAuditTab from './AdminAuditTab';
import styles from './admin.module.scss';

type AdminTab = 'overview' | 'crypto' | 'audit';

export default function Admin() {
    const navigate = useNavigate();
    const { user: currentUser } = useAuth();
    const { addToast } = useToast();

    const [activeTab, setActiveTab] = useState<AdminTab>('overview');
    const [stats, setStats] = useState<AdminStats | null>(null);
    const [users, setUsers] = useState<AdminUserInfo[]>([]);
    const [settings, setSettings] = useState<SystemSettings | null>(null);
    const [loading, setLoading] = useState(true);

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
            } catch (err) {
                console.error('Failed to load admin data:', err);
                addToast('Failed to load admin panel', 'error');
            } finally {
                setLoading(false);
            }
        };

        void loadAll();
    }, [currentUser, navigate, addToast]);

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

    const refreshUsers = useCallback(async () => {
        const refreshedUsers = await adminService.getUsers();
        setUsers(refreshedUsers);
    }, []);

    const refreshStats = useCallback(async () => {
        const statsData = await adminService.getStats();
        setStats(statsData);
    }, []);

    const refreshStatsQuiet = useCallback(() => {
        adminService.getStats().then(setStats).catch(() => {});
    }, []);

    if (loading) {
        return (
            <div className={styles.container}>
                <FullPageLoader />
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

    return (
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

                    {settings && (
                        <AdminSettingsTab
                            settings={settings}
                            onSettingsUpdated={setSettings}
                            onUsersRefresh={refreshUsers}
                        />
                    )}

                    <AdminUsersTab
                        users={users}
                        currentUserId={currentUser?.id}
                        onUsersChange={setUsers}
                        onStatsRefresh={refreshStats}
                    />
                </div>
            ) : activeTab === 'crypto' ? (
                <AdminCryptoTab onCopy={copyText} onStatsRefresh={refreshStatsQuiet} />
            ) : (
                <AdminAuditTab onCopy={copyText} />
            )}
        </div>
    );
}
