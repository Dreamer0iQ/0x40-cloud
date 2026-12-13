import { useEffect, useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import ToolBar from '../../elements/toolBar/toolbar';
import SearchBar from '../../elements/searchBar/searchbar';
import FullPageLoader from '../../elements/FullPageLoader/FullPageLoader';
import { adminService } from '../../services/adminService';
import { authService } from '../../services/authService';
import { fileService } from '../../services/fileService';
import type { AdminStats, AdminUserInfo, SystemSettings, User, UserRole } from '../../types/auth';
import { useToast } from '../../contexts/toastContext';
import styles from './admin.module.scss';

const BYTES_PER_GB = 1024 * 1024 * 1024;

function bytesToGBString(bytes: number): string {
    if (!bytes || bytes <= 0) return '0';
    return String(Math.round((bytes / BYTES_PER_GB) * 100) / 100);
}

export default function Admin() {
    const navigate = useNavigate();
    const { addToast } = useToast();

    const [currentUser, setCurrentUser] = useState<User | null>(null);
    const [stats, setStats] = useState<AdminStats | null>(null);
    const [users, setUsers] = useState<AdminUserInfo[]>([]);
    const [settings, setSettings] = useState<SystemSettings | null>(null);
    const [loading, setLoading] = useState(true);

    // Settings form state
    const [disableReg, setDisableReg] = useState(false);
    const [defaultQuotaGB, setDefaultQuotaGB] = useState('10');
    const [maxUploadGB, setMaxUploadGB] = useState('5');
    const [savingSettings, setSavingSettings] = useState(false);

    // Users table state
    const [userFilter, setUserFilter] = useState('');
    const [editingQuotaUserId, setEditingQuotaUserId] = useState<number | null>(null);
    const [editingQuotaGB, setEditingQuotaGB] = useState('');
    const [busyUserId, setBusyUserId] = useState<number | null>(null);

    const loadAll = async () => {
        try {
            const me = await authService.getMe();
            setCurrentUser(me);
            if (me.role !== 'admin') {
                navigate('/dashboard', { replace: true });
                return;
            }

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
        } catch (err) {
            console.error('Failed to load admin data:', err);
            addToast('Failed to load admin panel', 'error');
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        loadAll();
    }, []);

    const handleSaveSettings = async (e: React.FormEvent) => {
        e.preventDefault();
        const quotaNum = parseFloat(defaultQuotaGB);
        const maxUpNum = parseFloat(maxUploadGB);

        if (Number.isNaN(quotaNum) || quotaNum <= 0) {
            addToast('Default user quota must be greater than 0 GB', 'warning');
            return;
        }
        if (Number.isNaN(maxUpNum) || maxUpNum <= 0) {
            addToast('Max upload size must be greater than 0 GB', 'warning');
            return;
        }

        try {
            setSavingSettings(true);
            const updated = await adminService.updateSettings({
                disable_registration: disableReg,
                default_storage_limit: Math.round(quotaNum * BYTES_PER_GB),
                max_upload_size: Math.round(maxUpNum * BYTES_PER_GB),
            });
            setSettings(updated);
            setDisableReg(updated.disable_registration);
            setDefaultQuotaGB(bytesToGBString(updated.default_storage_limit));
            setMaxUploadGB(bytesToGBString(updated.max_upload_size));
            // Refresh users so effective_limit updates
            const refreshedUsers = await adminService.getUsers();
            setUsers(refreshedUsers);
            addToast('Cloud settings saved', 'success');
        } catch (err: unknown) {
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Failed to save settings';
            addToast(msg, 'error');
        } finally {
            setSavingSettings(false);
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
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Failed to update user';
            addToast(msg, 'error');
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
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Failed to update role';
            addToast(msg, 'error');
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
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Failed to update quota';
            addToast(msg, 'error');
        } finally {
            setBusyUserId(null);
        }
    };

    const handleDeleteUser = async (target: AdminUserInfo) => {
        if (!confirm(`Permanently delete user "${target.username}" and all their files? This cannot be undone.`)) {
            return;
        }
        try {
            setBusyUserId(target.id);
            await adminService.deleteUser(target.id);
            setUsers((prev) => prev.filter((u) => u.id !== target.id));
            const statsData = await adminService.getStats();
            setStats(statsData);
            addToast(`Deleted user "${target.username}"`, 'success');
        } catch (err: unknown) {
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Failed to delete user';
            addToast(msg, 'error');
        } finally {
            setBusyUserId(null);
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

    if (loading) {
        return <FullPageLoader />;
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
        <div className={styles.wrapper}>
            <ToolBar>
                <SearchBar />
                <div className={styles.container}>
                    <div className={styles.pageHeader}>
                        <div>
                            <h1>Admin Panel</h1>
                            <p>Monitor cloud storage, configure policies, and manage user quotas.</p>
                        </div>
                    </div>

                    {/* Overview Cards */}
                    {stats && (
                        <div className={styles.metricsGrid}>
                            <div className={styles.metricCard}>
                                <span className={styles.metricLabel}>Total Users</span>
                                <span className={styles.metricValue}>{stats.total_users}</span>
                                <span className={styles.metricSub}>{stats.active_users} active</span>
                            </div>
                            <div className={styles.metricCard}>
                                <span className={styles.metricLabel}>Total Files</span>
                                <span className={styles.metricValue}>{stats.total_files}</span>
                                <span className={styles.metricSub}>Across all accounts</span>
                            </div>
                            <div className={styles.metricCard}>
                                <span className={styles.metricLabel}>Storage Used</span>
                                <span className={styles.metricValue}>
                                    {fileService.formatFileSize(stats.total_used_bytes)}
                                </span>
                                <span className={styles.metricSub}>Plaintext footprint</span>
                            </div>
                            <div className={styles.metricCard}>
                                <span className={styles.metricLabel}>Storage Backend</span>
                                <span className={styles.metricValue}>{storageBackendName}</span>
                                <span className={styles.metricSub} title={diskSub}>{diskSub}</span>
                            </div>
                        </div>
                    )}

                    {/* Cloud Settings Card */}
                    {settings && (
                        <section className={styles.card}>
                            <div className={styles.cardHeader}>
                                <div>
                                    <h2>Cloud Settings</h2>
                                    <p>Global limits and registration controls applied across the server.</p>
                                </div>
                            </div>

                            <form className={styles.settingsForm} onSubmit={handleSaveSettings}>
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

                                    <label className={styles.toggleBox}>
                                        <div className={styles.toggleInfo}>
                                            <span className={styles.toggleTitle}>Disable Registration</span>
                                            <span className={styles.toggleDesc}>Block new public sign-ups</span>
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

                                <div className={styles.settingsActions}>
                                    <button type="submit" className={styles.primaryBtn} disabled={savingSettings}>
                                        {savingSettings ? 'Saving...' : 'Save Settings'}
                                    </button>
                                </div>
                            </form>
                        </section>
                    )}

                    {/* Users Table Card */}
                    <section className={styles.card}>
                        <div className={styles.cardHeader}>
                            <div>
                                <h2>Users ({users.length})</h2>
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
                                        <th>Actions</th>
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
                                                            {isSelf && <span className={styles.youTag}>you</span>}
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
                                                    <span className={`${styles.pill} ${u.totp_enabled ? styles.pillSuccess : ''}`}>
                                                        {u.totp_enabled ? 'Enabled' : 'Off'}
                                                    </span>
                                                </td>
                                                <td>
                                                    <div className={styles.quotaCell}>
                                                        <div className={styles.quotaText}>
                                                            <span>{fileService.formatFileSize(u.used_bytes)}</span>
                                                            <span className={styles.quotaSep}>/</span>
                                                            <span>{fileService.formatFileSize(u.effective_limit)}</span>
                                                        </div>
                                                        <div className={styles.miniBar}>
                                                            <div
                                                                className={styles.miniBarFill}
                                                                style={{ width: `${pct}%` }}
                                                            />
                                                        </div>
                                                        <span className={styles.quotaFiles}>
                                                            {u.file_count} file{u.file_count !== 1 ? 's' : ''}
                                                            {u.storage_limit > 0 ? ' • Custom quota' : ''}
                                                        </span>
                                                    </div>
                                                </td>
                                                <td>
                                                    <button
                                                        type="button"
                                                        className={`${styles.statusToggle} ${u.is_active ? styles.statusActive : styles.statusInactive}`}
                                                        onClick={() => handleToggleActive(u)}
                                                        disabled={isSelf || isBusy}
                                                        title={isSelf ? 'Cannot deactivate yourself' : 'Toggle active status'}
                                                    >
                                                        {u.is_active ? 'Active' : 'Disabled'}
                                                    </button>
                                                </td>
                                                <td>
                                                    {isEditingQuota ? (
                                                        <div className={styles.inlineQuotaEdit}>
                                                            <input
                                                                type="number"
                                                                step="0.5"
                                                                min="0"
                                                                value={editingQuotaGB}
                                                                onChange={(e) => setEditingQuotaGB(e.target.value)}
                                                                placeholder="GB (0=default)"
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
                                                                    className={styles.smallDangerBtn}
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
            </ToolBar>
        </div>
    );
}
