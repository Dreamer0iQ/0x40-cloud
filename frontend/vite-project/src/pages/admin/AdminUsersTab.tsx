import { useCallback, useId, useMemo, useRef, useState } from 'react';
import { adminService } from '../../services/adminService';
import { fileService } from '../../services/fileService';
import type {
    AdminUserDropBoxItem,
    AdminUserInfo,
    AdminUserPublicLinks,
    StepUpCredentials,
    UserRole,
} from '../../types/auth';
import type { SharedFile } from '../../types/share';
import { useAuth } from '../../contexts/useAuth';
import { useToast } from '../../contexts/useToast';
import { useDialogA11y } from '../../hooks/useDialogA11y';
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
    const [linksUser, setLinksUser] = useState<AdminUserInfo | null>(null);
    const [linksData, setLinksData] = useState<AdminUserPublicLinks | null>(null);
    const [linksLoading, setLinksLoading] = useState(false);
    const [linksError, setLinksError] = useState<string | null>(null);
    const linksModalRef = useRef<HTMLDivElement>(null);
    const linksTitleId = useId();

    const closeLinksModal = useCallback(() => {
        setLinksUser(null);
        setLinksData(null);
        setLinksError(null);
    }, []);

    useDialogA11y({
        isOpen: Boolean(linksUser) && !pendingStepUp,
        containerRef: linksModalRef,
        onClose: closeLinksModal,
    });

    const loadUserLinks = async (target: AdminUserInfo) => {
        setLinksUser(target);
        setLinksLoading(true);
        setLinksError(null);
        try {
            const data = await adminService.getUserPublicLinks(target.id);
            setLinksData(data);
        } catch (err: unknown) {
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Failed to load public links';
            setLinksError(msg);
            setLinksData({ shares: [], drop_boxes: [] });
        } finally {
            setLinksLoading(false);
        }
    };

    const handleRevokeShare = (target: AdminUserInfo, share: SharedFile) => {
        setPendingStepUp({
            title: 'Revoke Share Link',
            description: `Revoke public share "${share.name || share.token}" owned by "${target.username}"?`,
            confirmLabel: 'Revoke Share',
            danger: true,
            run: async (credentials) => {
                await adminService.revokeUserShare(target.id, share.id, credentials);
                setPendingStepUp(null);
                addToast(`Revoked share for ${target.username}`, 'success');
                await loadUserLinks(target);
            },
        });
    };

    const handleRevokeDropBox = (target: AdminUserInfo, box: AdminUserDropBoxItem) => {
        setPendingStepUp({
            title: 'Revoke Drop-Box',
            description: `Permanently delete Drop-Box "${box.title || box.token}" owned by "${target.username}"?`,
            confirmLabel: 'Revoke Drop-Box',
            danger: true,
            run: async (credentials) => {
                await adminService.revokeUserDropBox(target.id, box.id, credentials);
                setPendingStepUp(null);
                addToast(`Revoked Drop-Box for ${target.username}`, 'success');
                await loadUserLinks(target);
            },
        });
    };

    const handleRevokeAllLinks = (target: AdminUserInfo) => {
        setPendingStepUp({
            title: 'Revoke All Public Links',
            description: `Permanently revoke ALL share links and Drop-Boxes owned by "${target.username}"?`,
            confirmLabel: 'Revoke All Links',
            danger: true,
            run: async (credentials) => {
                const res = await adminService.revokeAllUserPublicLinks(target.id, credentials);
                setPendingStepUp(null);
                addToast(
                    `Revoked ${res.shares_revoked} share(s) and ${res.drop_boxes_revoked} Drop-Box(es)`,
                    'success'
                );
                await loadUserLinks(target);
            },
        });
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

    const handleGrantStepUpUnlock = (target: AdminUserInfo) => {
        setPendingStepUp({
            title: 'Grant Temporary Step-Up Unlock',
            description: `Grant "${target.username}" a temporary 15-minute step-up unlock so they can set a local password or enroll a passkey without SSO re-authentication.`,
            confirmLabel: 'Unlock 15m',
            run: async (credentials) => {
                try {
                    setBusyUserId(target.id);
                    const resp = await adminService.grantStepUpUnlock(target.id, credentials, 15);
                    onUsersChange((prev) =>
                        prev.map((u) =>
                            u.id === target.id
                                ? { ...u, step_up_unlock_until: resp.step_up_unlock_until }
                                : u
                        )
                    );
                    setPendingStepUp(null);
                    addToast(`Granted 15-minute step-up unlock for ${target.username}`, 'success');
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
                                                {!isSelf && u.has_local_password === false && u.is_active && (
                                                    <button
                                                        type="button"
                                                        className={styles.smallSecondaryBtn}
                                                        onClick={() => void handleGrantStepUpUnlock(u)}
                                                        disabled={isBusy}
                                                        title="Grant a temporary 15-minute step-up unlock"
                                                    >
                                                        Unlock Step-Up
                                                    </button>
                                                )}
                                                <button
                                                    type="button"
                                                    className={styles.smallSecondaryBtn}
                                                    onClick={() => void loadUserLinks(u)}
                                                    disabled={isBusy}
                                                >
                                                    Links
                                                </button>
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

            {linksUser && (
                <div
                    className={styles.linksOverlay}
                    onClick={closeLinksModal}
                    role="presentation"
                >
                    <div
                        ref={linksModalRef}
                        className={styles.linksModal}
                        role="dialog"
                        aria-modal="true"
                        aria-labelledby={linksTitleId}
                        onClick={(e) => e.stopPropagation()}
                    >
                        <div className={styles.linksModalHeader}>
                            <div>
                                <h3 id={linksTitleId} className={styles.linksModalTitle}>
                                    Public Links · {linksUser.username}
                                </h3>
                                <p className={styles.linksModalSubtitle}>
                                    {linksUser.is_active
                                        ? 'Inspect or revoke active shares and Drop-Boxes for this user.'
                                        : 'User is deactivated — all public shares and Drop-Boxes are currently blocked.'}
                                </p>
                            </div>
                            <button
                                type="button"
                                className={styles.smallSecondaryBtn}
                                onClick={closeLinksModal}
                                aria-label="Close links dialog"
                            >
                                Close
                            </button>
                        </div>

                        <div className={styles.linksModalBody}>
                            {linksLoading ? (
                                <p className={styles.linksMuted}>Loading shares and Drop-Boxes...</p>
                            ) : linksError ? (
                                <p className={styles.linksError} role="alert">
                                    {linksError}
                                </p>
                            ) : (
                                <>
                                    <div className={styles.linksSection}>
                                        <div className={styles.linksSectionHeader}>
                                            <h4>Shares ({linksData?.shares.length ?? 0})</h4>
                                        </div>
                                        {!linksData?.shares.length ? (
                                            <p className={styles.linksMuted}>No shares found.</p>
                                        ) : (
                                            <ul className={styles.linksList}>
                                                {linksData.shares.map((s) => (
                                                    <li key={s.id} className={styles.linksRow}>
                                                        <div className={styles.linksRowMeta}>
                                                            <span className={styles.linksRowTitle}>
                                                                {s.name || s.folder_path || s.token}
                                                            </span>
                                                            <span className={styles.linksRowSub}>
                                                                {s.is_zk ? 'ZK · ' : `${s.share_type} · `}
                                                                {s.downloads}
                                                                {s.limit ? `/${s.limit}` : ''} downloads
                                                                {s.burn_after_read ? ' · Burn-after-read' : ''}
                                                            </span>
                                                        </div>
                                                        <button
                                                            type="button"
                                                            className={styles.dangerGhostBtn}
                                                            onClick={() => handleRevokeShare(linksUser, s)}
                                                        >
                                                            Revoke
                                                        </button>
                                                    </li>
                                                ))}
                                            </ul>
                                        )}
                                    </div>

                                    <div className={styles.linksSection}>
                                        <div className={styles.linksSectionHeader}>
                                            <h4>Drop-Boxes ({linksData?.drop_boxes.length ?? 0})</h4>
                                        </div>
                                        {!linksData?.drop_boxes.length ? (
                                            <p className={styles.linksMuted}>No Drop-Boxes found.</p>
                                        ) : (
                                            <ul className={styles.linksList}>
                                                {linksData.drop_boxes.map((b) => (
                                                    <li key={b.id} className={styles.linksRow}>
                                                        <div className={styles.linksRowMeta}>
                                                            <span className={styles.linksRowTitle}>
                                                                {b.title || b.token}
                                                            </span>
                                                            <span className={styles.linksRowSub}>
                                                                {b.folder_path} · {b.is_active ? 'Active' : 'Paused'} ·{' '}
                                                                {b.upload_count}
                                                                {b.max_files ? `/${b.max_files}` : ''} uploads
                                                            </span>
                                                        </div>
                                                        <button
                                                            type="button"
                                                            className={styles.dangerGhostBtn}
                                                            onClick={() => handleRevokeDropBox(linksUser, b)}
                                                        >
                                                            Revoke
                                                        </button>
                                                    </li>
                                                ))}
                                            </ul>
                                        )}
                                    </div>
                                </>
                            )}
                        </div>

                        {((linksData?.shares.length ?? 0) > 0 || (linksData?.drop_boxes.length ?? 0) > 0) && (
                            <div className={styles.linksModalFooter}>
                                <button
                                    type="button"
                                    className={styles.dangerGhostBtnMd}
                                    onClick={() => handleRevokeAllLinks(linksUser)}
                                >
                                    Revoke All Links
                                </button>
                            </div>
                        )}
                    </div>
                </div>
            )}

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
