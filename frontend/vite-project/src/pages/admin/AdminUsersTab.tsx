import { useMemo, useState } from 'react';
import { adminService } from '../../services/adminService';
import { fileService } from '../../services/fileService';
import type { AdminUserInfo, StepUpCredentials, UserRole } from '../../types/auth';
import { useAuth } from '../../contexts/useAuth';
import { useToast } from '../../contexts/useToast';
import StepUpModal from '../../elements/stepUpModal/StepUpModal';
import { BYTES_PER_GB, bytesToGBString } from './adminUtils';
import styles from './admin.module.scss';

interface PendingUserStepUp {
    title: string;
    description: string;
    confirmLabel: string;
    danger?: boolean;
    run: (credentials: StepUpCredentials) => Promise<void>;
}

interface AdminUsersTabProps {
    users: AdminUserInfo[];
    currentUserId: number | undefined;
    onUsersChange: React.Dispatch<React.SetStateAction<AdminUserInfo[]>>;
    onStatsRefresh: () => Promise<void>;
}

export default function AdminUsersTab({
    users,
    currentUserId,
    onUsersChange,
    onStatsRefresh,
}: AdminUsersTabProps) {
    const { user: currentUser, refreshUser } = useAuth();
    const { addToast } = useToast();

    const [userFilter, setUserFilter] = useState('');
    const [editingQuotaUserId, setEditingQuotaUserId] = useState<number | null>(null);
    const [editingQuotaGB, setEditingQuotaGB] = useState('');
    const [busyUserId, setBusyUserId] = useState<number | null>(null);
    const [pendingStepUp, setPendingStepUp] = useState<PendingUserStepUp | null>(null);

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

    const handleToggleActive = (target: AdminUserInfo) => {
        const nextActive = !target.is_active;
        setPendingStepUp({
            title: nextActive ? 'Activate User' : 'Disable User',
            description: nextActive
                ? `Confirm your identity to reactivate account "${target.username}".`
                : `Confirm your identity to disable account "${target.username}" and block sign-ins.`,
            confirmLabel: nextActive ? 'Activate User' : 'Disable User',
            danger: !nextActive,
            run: async (credentials) => {
                try {
                    setBusyUserId(target.id);
                    const updated = await adminService.updateUser(target.id, {
                        is_active: nextActive,
                        ...credentials,
                    });
                    onUsersChange((prev) => prev.map((u) => (u.id === target.id ? updated : u)));
                    setPendingStepUp(null);
                    addToast(
                        `${target.username} ${updated.is_active ? 'activated' : 'disabled'}`,
                        'success'
                    );
                } finally {
                    setBusyUserId(null);
                }
            },
        });
    };

    const handleChangeRole = (target: AdminUserInfo, role: UserRole) => {
        if (target.role === role) return;
        setPendingStepUp({
            title: 'Change User Role',
            description: `Confirm your identity to change "${target.username}" from ${target.role} to ${role}.`,
            confirmLabel: 'Update Role',
            danger: role === 'admin',
            run: async (credentials) => {
                try {
                    setBusyUserId(target.id);
                    const updated = await adminService.updateUser(target.id, {
                        role,
                        ...credentials,
                    });
                    onUsersChange((prev) => prev.map((u) => (u.id === target.id ? updated : u)));
                    setPendingStepUp(null);
                    addToast(`Updated ${target.username} role to ${role}`, 'success');
                } finally {
                    setBusyUserId(null);
                }
            },
        });
    };

    const startEditQuota = (target: AdminUserInfo) => {
        setEditingQuotaUserId(target.id);
        setEditingQuotaGB(target.storage_limit > 0 ? bytesToGBString(target.storage_limit) : '0');
    };

    const handleSaveQuota = (target: AdminUserInfo) => {
        const val = parseFloat(editingQuotaGB);
        if (Number.isNaN(val) || val < 0) {
            addToast('Enter 0 for system default, or a positive number of GB', 'warning');
            return;
        }
        const storageLimit = val === 0 ? 0 : Math.round(val * BYTES_PER_GB);
        setPendingStepUp({
            title: 'Update Storage Quota',
            description:
                val === 0
                    ? `Confirm your identity to reset "${target.username}" to the system default storage quota.`
                    : `Confirm your identity to set "${target.username}" storage quota to ${val} GB.`,
            confirmLabel: 'Save Quota',
            run: async (credentials) => {
                try {
                    setBusyUserId(target.id);
                    const updated = await adminService.updateUser(target.id, {
                        storage_limit: storageLimit,
                        ...credentials,
                    });
                    onUsersChange((prev) => prev.map((u) => (u.id === target.id ? updated : u)));
                    setEditingQuotaUserId(null);
                    setPendingStepUp(null);
                    addToast(`Quota updated for ${target.username}`, 'success');
                } finally {
                    setBusyUserId(null);
                }
            },
        });
    };

    const handleDeleteUser = (target: AdminUserInfo) => {
        setPendingStepUp({
            title: 'Delete User',
            description: `Permanently delete user "${target.username}" and all their files? This cannot be undone.`,
            confirmLabel: 'Delete User',
            danger: true,
            run: async (credentials) => {
                try {
                    setBusyUserId(target.id);
                    await adminService.deleteUser(target.id, credentials);
                    onUsersChange((prev) => prev.filter((u) => u.id !== target.id));
                    setPendingStepUp(null);
                    await onStatsRefresh();
                    addToast(`Deleted user "${target.username}"`, 'success');
                } finally {
                    setBusyUserId(null);
                }
            },
        });
    };

    return (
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
                    aria-label="Filter users"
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
                            const isSelf = currentUserId === u.id;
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
                                            aria-label={`Role for ${u.username}`}
                                            value={u.role}
                                            disabled={isSelf || isBusy}
                                            onChange={(e) => void handleChangeRole(u, e.target.value as UserRole)}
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
                                            onClick={() => void handleToggleActive(u)}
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
                                                    aria-label={`Quota in GB for ${u.username}`}
                                                    value={editingQuotaGB}
                                                    onChange={(e) => setEditingQuotaGB(e.target.value)}
                                                    placeholder="GB"
                                                    title="Quota in GB (0 = system default)"
                                                />
                                                <button
                                                    type="button"
                                                    className={styles.smallPrimaryBtn}
                                                    onClick={() => void handleSaveQuota(u)}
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
                                                        onClick={() => void handleDeleteUser(u)}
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

            <StepUpModal
                isOpen={Boolean(pendingStepUp)}
                title={pendingStepUp?.title ?? ''}
                description={pendingStepUp?.description ?? ''}
                confirmLabel={pendingStepUp?.confirmLabel ?? 'Confirm'}
                danger={pendingStepUp?.danger}
                hasLocalPassword={currentUser?.has_local_password}
                totpEnabled={currentUser?.totp_enabled}
                onConfirm={async (credentials) => {
                    if (!pendingStepUp) return;
                    await pendingStepUp.run(credentials);
                }}
                onCancel={() => setPendingStepUp(null)}
                onRequires2FA={() => void refreshUser()}
            />
        </section>
    );
}
