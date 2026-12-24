import { useCallback, useEffect, useId, useRef, useState, type KeyboardEvent } from 'react';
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
const ADMIN_TABS: readonly AdminTab[] = ['overview', 'crypto', 'audit'];

export default function Admin() {
    const navigate = useNavigate();
    const { user: currentUser } = useAuth();
    const { addToast } = useToast();
    const tabsId = useId();
    const tabRefs = useRef<Record<AdminTab, HTMLButtonElement | null>>({
        overview: null,
        crypto: null,
        audit: null,
    });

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

    const handleTabKeyDown = (e: KeyboardEvent<HTMLButtonElement>, current: AdminTab) => {
        if (e.metaKey || e.ctrlKey || e.altKey) return;
        const idx = ADMIN_TABS.indexOf(current);
        let nextIdx = -1;
        if (e.key === 'ArrowRight') {
            nextIdx = (idx + 1) % ADMIN_TABS.length;
        } else if (e.key === 'ArrowLeft') {
            nextIdx = (idx - 1 + ADMIN_TABS.length) % ADMIN_TABS.length;
        } else if (e.key === 'Home') {
            nextIdx = 0;
        } else if (e.key === 'End') {
            nextIdx = ADMIN_TABS.length - 1;
        }
        if (nextIdx >= 0) {
            e.preventDefault();
            const nextTab = ADMIN_TABS[nextIdx];
            setActiveTab(nextTab);
            tabRefs.current[nextTab]?.focus();
        }
    };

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
                    ref={(el) => {
                        tabRefs.current.overview = el;
                    }}
                    id={`${tabsId}-tab-overview`}
                    type="button"
                    role="tab"
                    aria-selected={activeTab === 'overview'}
                    aria-controls={`${tabsId}-panel-overview`}
                    tabIndex={activeTab === 'overview' ? 0 : -1}
                    className={`${styles.tabBtn} ${activeTab === 'overview' ? styles.tabActive : ''}`}
                    onClick={() => setActiveTab('overview')}
                    onKeyDown={(e) => handleTabKeyDown(e, 'overview')}
                >
                    Overview &amp; Users
                </button>
                <button
                    ref={(el) => {
                        tabRefs.current.crypto = el;
                    }}
                    id={`${tabsId}-tab-crypto`}
                    type="button"
                    role="tab"
                    aria-selected={activeTab === 'crypto'}
                    aria-controls={`${tabsId}-panel-crypto`}
                    tabIndex={activeTab === 'crypto' ? 0 : -1}
                    className={`${styles.tabBtn} ${activeTab === 'crypto' ? styles.tabActive : ''}`}
                    onClick={() => setActiveTab('crypto')}
                    onKeyDown={(e) => handleTabKeyDown(e, 'crypto')}
                >
                    Crypto &amp; Maintenance
                </button>
                <button
                    ref={(el) => {
                        tabRefs.current.audit = el;
                    }}
                    id={`${tabsId}-tab-audit`}
                    type="button"
                    role="tab"
                    aria-selected={activeTab === 'audit'}
                    aria-controls={`${tabsId}-panel-audit`}
                    tabIndex={activeTab === 'audit' ? 0 : -1}
                    className={`${styles.tabBtn} ${activeTab === 'audit' ? styles.tabActive : ''}`}
                    onClick={() => setActiveTab('audit')}
                    onKeyDown={(e) => handleTabKeyDown(e, 'audit')}
                >
                    Audit Log
                </button>
            </div>

            <div
                id={`${tabsId}-panel-${activeTab}`}
                role="tabpanel"
                aria-labelledby={`${tabsId}-tab-${activeTab}`}
            >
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
        </div>
    );
}
