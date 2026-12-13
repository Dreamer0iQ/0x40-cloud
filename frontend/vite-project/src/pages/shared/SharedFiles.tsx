import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { QRCodeSVG } from 'qrcode.react';
import { shareService } from '../../services/shareService';
import type { SharedFile } from '../../services/shareService';
import { dropboxService } from '../../services/dropboxService';
import type { DropBox } from '../../services/dropboxService';
import { fileService } from '../../services/fileService';
import ToolBar from '../../elements/toolBar/toolbar';
import SearchBar from '../../elements/searchBar/searchbar';
import DropBoxModal from '../../elements/dropBoxModal/DropBoxModal';
import styles from './sharedFiles.module.scss';
import FullPageLoader from '../../elements/FullPageLoader/FullPageLoader';
import { useToast } from '../../contexts/toastContext';

type SharedTab = 'shares' | 'dropboxes';

interface QrTarget {
    title: string;
    url: string;
}

export default function SharedFiles() {
    const [searchParams, setSearchParams] = useSearchParams();
    const initialTab: SharedTab = searchParams.get('tab') === 'dropboxes' ? 'dropboxes' : 'shares';
    const [activeTab, setActiveTab] = useState<SharedTab>(initialTab);

    const [shares, setShares] = useState<SharedFile[]>([]);
    const [dropBoxes, setDropBoxes] = useState<DropBox[]>([]);
    const [loading, setLoading] = useState(true);
    const [togglingToken, setTogglingToken] = useState<string | null>(null);
    const [qrTarget, setQrTarget] = useState<QrTarget | null>(null);
    const [dropBoxModalOpen, setDropBoxModalOpen] = useState(false);
    const { addToast } = useToast();

    useEffect(() => {
        loadAll();
    }, []);

    const loadAll = async () => {
        try {
            setLoading(true);
            const [sharesResult, dropBoxesResult] = await Promise.allSettled([
                shareService.listShares(),
                dropboxService.listDropBoxes(),
            ]);

            if (sharesResult.status === 'fulfilled') {
                setShares(sharesResult.value);
            } else {
                console.error('Failed to load shared files:', sharesResult.reason);
                addToast('Failed to load shared links', 'error');
            }

            if (dropBoxesResult.status === 'fulfilled') {
                setDropBoxes(dropBoxesResult.value);
            } else {
                console.error('Failed to load drop-boxes:', dropBoxesResult.reason);
                addToast('Failed to load Drop-Boxes', 'error');
            }
        } finally {
            setLoading(false);
        }
    };

    const handleSwitchTab = (tab: SharedTab) => {
        setActiveTab(tab);
        if (tab === 'dropboxes') {
            setSearchParams({ tab: 'dropboxes' }, { replace: true });
        } else {
            setSearchParams({}, { replace: true });
        }
    };

    const handleRevokeShare = async (token: string) => {
        if (!confirm('Are you sure you want to revoke this share link? It will stop working immediately.')) return;

        try {
            await shareService.revokeShare(token);
            setShares((prev) => prev.filter((s) => s.token !== token));
            const shareUrl = getShareUrl(token);
            if (qrTarget?.url === shareUrl) setQrTarget(null);
            addToast('Share link revoked', 'success');
        } catch (error) {
            console.error('Failed to revoke share:', error);
            addToast('Failed to revoke share', 'error');
        }
    };

    const handleToggleDropBox = async (db: DropBox) => {
        try {
            setTogglingToken(db.token);
            const updated = await dropboxService.toggleDropBox(db.token);
            setDropBoxes((prev) => prev.map((item) => (item.token === db.token ? updated : item)));
            addToast(updated.is_active ? 'Drop-Box resumed' : 'Drop-Box paused', 'success');
        } catch (error) {
            console.error('Failed to toggle drop-box:', error);
            addToast('Failed to update Drop-Box status', 'error');
        } finally {
            setTogglingToken(null);
        }
    };

    const handleDeleteDropBox = async (db: DropBox) => {
        if (!confirm(`Delete Drop-Box "${db.title}"? The upload link will stop working immediately (already uploaded files are kept).`)) {
            return;
        }
        try {
            await dropboxService.deleteDropBox(db.token);
            setDropBoxes((prev) => prev.filter((item) => item.token !== db.token));
            const dropUrl = getDropBoxUrl(db.token);
            if (qrTarget?.url === dropUrl) setQrTarget(null);
            addToast('Drop-Box deleted', 'success');
        } catch (error) {
            console.error('Failed to delete drop-box:', error);
            addToast('Failed to delete Drop-Box', 'error');
        }
    };

    const getShareUrl = (token: string) => `${window.location.origin}/share/${token}`;
    const getDropBoxUrl = (token: string) => `${window.location.origin}/drop/${token}`;

    const getShareName = (share: SharedFile) => {
        if (share.share_type === 'folder') {
            return share.folder_name || share.folder_path || 'Folder';
        }
        return share.file?.original_name || 'Unknown file';
    };

    const copyUrl = async (url: string) => {
        try {
            if (navigator.clipboard && navigator.clipboard.writeText) {
                await navigator.clipboard.writeText(url);
            } else {
                const textArea = document.createElement('textarea');
                textArea.value = url;
                textArea.style.position = 'fixed';
                textArea.style.left = '-9999px';
                document.body.appendChild(textArea);
                textArea.select();
                document.execCommand('copy');
                document.body.removeChild(textArea);
            }
            addToast('Link copied to clipboard', 'success');
        } catch {
            addToast('Failed to copy link', 'error');
        }
    };

    const formatExpiry = (expiresAt?: string | null) => {
        if (!expiresAt) return { text: 'Never', expired: false };
        const d = new Date(expiresAt);
        const expired = d.getTime() < Date.now();
        return { text: d.toLocaleDateString(), expired };
    };

    return (
        <div className={styles.wrapper}>
            <ToolBar>
                <SearchBar />
                <div className={styles.container}>
                    <div className={styles.pageHeader}>
                        <div className={styles.titleRow}>
                            <h1 className={styles.title}>Shared</h1>
                            <div className={styles.tabSwitcher} role="tablist" aria-label="Shared sections">
                                <button
                                    type="button"
                                    role="tab"
                                    aria-selected={activeTab === 'shares'}
                                    className={`${styles.tabBtn} ${activeTab === 'shares' ? styles.tabActive : ''}`}
                                    onClick={() => handleSwitchTab('shares')}
                                >
                                    <span>Outgoing Shares</span>
                                    <span className={styles.tabCount}>{shares.length}</span>
                                </button>
                                <button
                                    type="button"
                                    role="tab"
                                    aria-selected={activeTab === 'dropboxes'}
                                    className={`${styles.tabBtn} ${activeTab === 'dropboxes' ? styles.tabActive : ''}`}
                                    onClick={() => handleSwitchTab('dropboxes')}
                                >
                                    <span>Drop-Boxes</span>
                                    <span className={styles.tabCount}>{dropBoxes.length}</span>
                                </button>
                            </div>
                        </div>

                        {activeTab === 'dropboxes' && (
                            <button
                                type="button"
                                className={styles.newDropBoxBtn}
                                onClick={() => setDropBoxModalOpen(true)}
                            >
                                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
                                    <line x1="12" y1="5" x2="12" y2="19" />
                                    <line x1="5" y1="12" x2="19" y2="12" />
                                </svg>
                                <span>New Drop-Box</span>
                            </button>
                        )}
                    </div>

                    {loading ? (
                        <FullPageLoader />
                    ) : activeTab === 'shares' ? (
                        shares.length === 0 ? (
                            <div className={styles.empty}>
                                <svg width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
                                    <circle cx="18" cy="5" r="3" />
                                    <circle cx="6" cy="12" r="3" />
                                    <circle cx="18" cy="19" r="3" />
                                    <line x1="8.59" y1="13.51" x2="15.42" y2="17.49" />
                                    <line x1="15.41" y1="6.51" x2="8.59" y2="10.49" />
                                </svg>
                                <p>You haven't shared any files or folders yet.</p>
                                <span>Share any item from Storage to generate a link and QR code.</span>
                            </div>
                        ) : (
                            <div className={styles.list}>
                                <div className={styles.header}>
                                    <span>Item</span>
                                    <span>Downloads</span>
                                    <span>Expires</span>
                                    <span>Actions</span>
                                </div>
                                {shares.map((share) => {
                                    const isFolder = share.share_type === 'folder';
                                    const expiry = formatExpiry(share.expires_at);
                                    const name = getShareName(share);
                                    const shareUrl = getShareUrl(share.token);
                                    return (
                                        <div key={share.id} className={styles.item}>
                                            <div className={styles.nameCell}>
                                                <span className={`${styles.typeBadge} ${isFolder ? styles.folderBadge : styles.fileBadge}`}>
                                                    {isFolder ? 'Folder' : 'File'}
                                                </span>
                                                <span className={styles.itemName} title={name}>{name}</span>
                                                {share.burn_after_read && (
                                                    <span className={styles.burnBadge} title="Burn after read — self-destructs after 1 download">
                                                        <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
                                                            <path d="M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 0 0 2.5 2.5z" />
                                                        </svg>
                                                        Burn
                                                    </span>
                                                )}
                                                {share.has_password && (
                                                    <span className={styles.lockBadge} title="Password protected">
                                                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
                                                            <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                                                            <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                                                        </svg>
                                                    </span>
                                                )}
                                            </div>

                                            <div className={styles.metaCell}>
                                                {share.downloads}
                                                {share.limit ? ` / ${share.limit}` : ' / ∞'}
                                            </div>

                                            <div className={`${styles.metaCell} ${expiry.expired ? styles.expiredText : ''}`}>
                                                {expiry.expired ? `Expired (${expiry.text})` : expiry.text}
                                            </div>

                                            <div className={styles.actions}>
                                                <button type="button" onClick={() => copyUrl(shareUrl)} className={styles.linkBtn}>
                                                    Copy Link
                                                </button>
                                                <button
                                                    type="button"
                                                    onClick={() => setQrTarget({ title: name, url: shareUrl })}
                                                    className={styles.qrBtn}
                                                    title="Show QR Code"
                                                >
                                                    QR
                                                </button>
                                                <button type="button" onClick={() => handleRevokeShare(share.token)} className={styles.revokeBtn}>
                                                    Revoke
                                                </button>
                                            </div>
                                        </div>
                                    );
                                })}
                            </div>
                        )
                    ) : dropBoxes.length === 0 ? (
                        <div className={styles.empty}>
                            <svg width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
                                <polyline points="22 12 16 12 14 15 10 15 8 12 2 12" />
                                <path d="M5.45 5.11L2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z" />
                            </svg>
                            <p>No Drop-Boxes yet.</p>
                            <span>Create an encrypted write-only upload link so anyone can drop files directly into a folder without seeing its contents.</span>
                            <button
                                type="button"
                                className={styles.emptyActionBtn}
                                onClick={() => setDropBoxModalOpen(true)}
                            >
                                New Drop-Box
                            </button>
                        </div>
                    ) : (
                        <div className={styles.list}>
                            <div className={styles.dropHeader}>
                                <span>Drop-Box</span>
                                <span>Uploads</span>
                                <span>Quota</span>
                                <span>Expires</span>
                                <span>Actions</span>
                            </div>
                            {dropBoxes.map((db) => {
                                const expiry = formatExpiry(db.expires_at);
                                const dropUrl = getDropBoxUrl(db.token);
                                const usedPercent =
                                    db.max_total_size > 0
                                        ? Math.min(100, Math.round((db.total_uploaded_bytes * 100) / db.max_total_size))
                                        : 0;
                                return (
                                    <div key={db.id} className={styles.dropItem}>
                                        <div className={styles.dropTitleCell}>
                                            <div className={styles.dropTitleTop}>
                                                <span
                                                    className={`${styles.statusBadge} ${db.is_active ? styles.statusActive : styles.statusPaused}`}
                                                >
                                                    {db.is_active ? 'Active' : 'Paused'}
                                                </span>
                                                <span className={styles.itemName} title={db.title}>
                                                    {db.title}
                                                </span>
                                                {db.is_pq_encrypted && (
                                                    <span
                                                        className={styles.pqBadge}
                                                        title="X25519 + ML-KEM-768 offline key"
                                                    >
                                                        PQ
                                                    </span>
                                                )}
                                                {db.has_password && (
                                                    <span className={styles.lockBadge} title="Password protected">
                                                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
                                                            <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                                                            <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                                                        </svg>
                                                    </span>
                                                )}
                                            </div>
                                            <div className={styles.dropSubMeta}>
                                                <span className={styles.pathBadge} title={db.folder_path}>
                                                    {db.folder_path}
                                                </span>
                                                {db.is_pq_encrypted && db.pq_fingerprint && (
                                                    <span
                                                        className={styles.fpBadge}
                                                        title={`Offline PQ key fingerprint: ${db.pq_fingerprint}`}
                                                    >
                                                        fp:{db.pq_fingerprint}
                                                    </span>
                                                )}
                                                {db.description && (
                                                    <span className={styles.dropDesc} title={db.description}>
                                                        {db.description}
                                                    </span>
                                                )}
                                            </div>
                                        </div>

                                        <div className={styles.metaCell}>
                                            {db.upload_count}
                                            {db.max_files > 0 ? ` / ${db.max_files}` : ' / ∞'}
                                        </div>

                                        <div className={styles.quotaCell}>
                                            <span>
                                                {fileService.formatFileSize(db.total_uploaded_bytes)} / {fileService.formatFileSize(db.max_total_size)}
                                            </span>
                                            <div className={styles.miniBar}>
                                                <div className={styles.miniBarFill} style={{ width: `${usedPercent}%` }} />
                                            </div>
                                        </div>

                                        <div className={`${styles.metaCell} ${expiry.expired ? styles.expiredText : ''}`}>
                                            {expiry.expired ? `Expired (${expiry.text})` : expiry.text}
                                        </div>

                                        <div className={styles.actions}>
                                            <button type="button" onClick={() => copyUrl(dropUrl)} className={styles.linkBtn}>
                                                Copy Link
                                            </button>
                                            <button
                                                type="button"
                                                onClick={() => setQrTarget({ title: db.title, url: dropUrl })}
                                                className={styles.qrBtn}
                                                title="Show QR Code"
                                            >
                                                QR
                                            </button>
                                            <button
                                                type="button"
                                                onClick={() => handleToggleDropBox(db)}
                                                className={styles.pauseBtn}
                                                disabled={togglingToken === db.token}
                                            >
                                                {db.is_active ? 'Pause' : 'Resume'}
                                            </button>
                                            <button
                                                type="button"
                                                onClick={() => handleDeleteDropBox(db)}
                                                className={styles.revokeBtn}
                                            >
                                                Delete
                                            </button>
                                        </div>
                                    </div>
                                );
                            })}
                        </div>
                    )}
                </div>
            </ToolBar>

            <DropBoxModal
                isOpen={dropBoxModalOpen}
                onClose={() => setDropBoxModalOpen(false)}
                defaultFolderPath="/"
                onCreated={(newDropBox) => {
                    setDropBoxes((prev) => [newDropBox, ...prev]);
                }}
            />

            {qrTarget && (
                <div className={styles.qrOverlay} onClick={() => setQrTarget(null)}>
                    <div className={styles.qrModal} onClick={(e) => e.stopPropagation()}>
                        <div className={styles.qrModalHeader}>
                            <h3 title={qrTarget.title}>{qrTarget.title}</h3>
                            <button type="button" onClick={() => setQrTarget(null)} aria-label="Close">
                                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                                    <path d="M18 6L6 18M6 6L18 18" strokeLinecap="round" strokeLinejoin="round" />
                                </svg>
                            </button>
                        </div>
                        <div className={styles.qrBox}>
                            <QRCodeSVG
                                value={qrTarget.url}
                                size={192}
                                bgColor="#FFFFFF"
                                fgColor="#1E1E1E"
                                level="M"
                            />
                        </div>
                        <div className={styles.qrLinkRow}>
                            <input readOnly value={qrTarget.url} onFocus={(e) => e.currentTarget.select()} />
                            <button type="button" onClick={() => copyUrl(qrTarget.url)}>Copy</button>
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
}
