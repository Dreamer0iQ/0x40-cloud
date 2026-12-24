import { lazy, Suspense, useCallback, useEffect, useId, useRef, useState, type KeyboardEvent } from 'react';
import { useSearchParams } from 'react-router-dom';
import { QRCodeSVG } from 'qrcode.react';
import { shareService } from '../../services/shareService';
import type { SharedFile } from '../../services/shareService';
import { dropboxService } from '../../services/dropboxService';
import type { DropBox } from '../../services/dropboxService';
import { fileService } from '../../services/fileService';
import { copyTextToClipboard } from '../../utils/clipboard';
import { useDialogA11y } from '../../hooks/useDialogA11y';
import styles from './sharedFiles.module.scss';
import FullPageLoader from '../../elements/FullPageLoader/FullPageLoader';
import { useToast } from '../../contexts/useToast';
import { useConfirm } from '../../contexts/confirmContext';

const DropBoxModal = lazy(() => import('../../elements/dropBoxModal/DropBoxModal'));
const ShareModal = lazy(() => import('../../elements/shareModal/ShareModal'));

type SharedTab = 'shares' | 'dropboxes';
const SHARED_TABS: readonly SharedTab[] = ['shares', 'dropboxes'];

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
    const [zkShareModalOpen, setZkShareModalOpen] = useState(false);
    const qrModalRef = useRef<HTMLDivElement>(null);
    const qrTitleId = useId();
    const tabsId = useId();
    const tabRefs = useRef<Record<SharedTab, HTMLButtonElement | null>>({
        shares: null,
        dropboxes: null,
    });
    const { addToast } = useToast();
    const confirm = useConfirm();

    const closeQrModal = useCallback(() => setQrTarget(null), []);
    useDialogA11y({
        isOpen: Boolean(qrTarget),
        containerRef: qrModalRef,
        onClose: closeQrModal,
    });

    const loadAll = useCallback(async () => {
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
    }, [addToast]);

    useEffect(() => {
        void loadAll();
    }, [loadAll]);

    const handleSwitchTab = (tab: SharedTab) => {
        setActiveTab(tab);
        if (tab === 'dropboxes') {
            setSearchParams({ tab: 'dropboxes' }, { replace: true });
        } else {
            setSearchParams({}, { replace: true });
        }
    };

    const handleTabKeyDown = (e: KeyboardEvent<HTMLButtonElement>, current: SharedTab) => {
        const idx = SHARED_TABS.indexOf(current);
        let nextIdx = -1;
        if (e.key === 'ArrowRight') {
            nextIdx = (idx + 1) % SHARED_TABS.length;
        } else if (e.key === 'ArrowLeft') {
            nextIdx = (idx - 1 + SHARED_TABS.length) % SHARED_TABS.length;
        } else if (e.key === 'Home') {
            nextIdx = 0;
        } else if (e.key === 'End') {
            nextIdx = SHARED_TABS.length - 1;
        }
        if (nextIdx >= 0) {
            e.preventDefault();
            const nextTab = SHARED_TABS[nextIdx];
            handleSwitchTab(nextTab);
            tabRefs.current[nextTab]?.focus();
        }
    };

    const handleRevokeShare = async (token: string) => {
        const confirmed = await confirm({
            title: 'Revoke Share Link',
            message: 'Are you sure you want to revoke this share link? It will stop working immediately.',
            confirmLabel: 'Revoke Link',
            danger: true,
        });
        if (!confirmed) return;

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
        const confirmed = await confirm({
            title: 'Delete Drop-Box',
            message: `Delete Drop-Box "${db.title}"? The upload link will stop working immediately (already uploaded files are kept).`,
            confirmLabel: 'Delete Drop-Box',
            danger: true,
        });
        if (!confirmed) return;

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
            return share.folder_name || share.folder_path || share.name || 'Folder';
        }
        return share.file?.original_name || share.zk_file_name || share.name || 'Unknown file';
    };

    const copyUrl = async (url: string) => {
        const ok = await copyTextToClipboard(url);
        if (ok) {
            addToast('Link copied to clipboard', 'success');
        } else {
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
            <div className={styles.container}>
                    <div className={styles.pageHeader}>
                        <div className={styles.headerTop}>
                            <h1 className={styles.title}>Shared</h1>
                            {activeTab === 'shares' ? (
                                <button
                                    type="button"
                                    className={styles.newDropBoxBtn}
                                    onClick={() => setZkShareModalOpen(true)}
                                >
                                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                        <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                                        <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                                    </svg>
                                    <span>New ZK Share (Local File)</span>
                                </button>
                            ) : (
                                <button
                                    type="button"
                                    className={styles.newDropBoxBtn}
                                    onClick={() => setDropBoxModalOpen(true)}
                                >
                                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                        <line x1="12" y1="5" x2="12" y2="19" />
                                        <line x1="5" y1="12" x2="19" y2="12" />
                                    </svg>
                                    <span>New Drop-Box</span>
                                </button>
                            )}
                        </div>

                        <div className={styles.tabSwitcher} role="tablist" aria-label="Shared sections">
                            <button
                                ref={(el) => {
                                    tabRefs.current.shares = el;
                                }}
                                id={`${tabsId}-tab-shares`}
                                type="button"
                                role="tab"
                                aria-selected={activeTab === 'shares'}
                                aria-controls={`${tabsId}-panel-shares`}
                                tabIndex={activeTab === 'shares' ? 0 : -1}
                                className={`${styles.tabBtn} ${activeTab === 'shares' ? styles.tabActive : ''}`}
                                onClick={() => handleSwitchTab('shares')}
                                onKeyDown={(e) => handleTabKeyDown(e, 'shares')}
                            >
                                <span>Shared Links</span>
                                <span className={styles.tabCount}>{shares.length}</span>
                            </button>
                            <button
                                ref={(el) => {
                                    tabRefs.current.dropboxes = el;
                                }}
                                id={`${tabsId}-tab-dropboxes`}
                                type="button"
                                role="tab"
                                aria-selected={activeTab === 'dropboxes'}
                                aria-controls={`${tabsId}-panel-dropboxes`}
                                tabIndex={activeTab === 'dropboxes' ? 0 : -1}
                                className={`${styles.tabBtn} ${activeTab === 'dropboxes' ? styles.tabActive : ''}`}
                                onClick={() => handleSwitchTab('dropboxes')}
                                onKeyDown={(e) => handleTabKeyDown(e, 'dropboxes')}
                            >
                                <span>Drop-Boxes</span>
                                <span className={styles.tabCount}>{dropBoxes.length}</span>
                            </button>
                        </div>
                    </div>

                    <div
                        id={`${tabsId}-panel-${activeTab}`}
                        role="tabpanel"
                        aria-labelledby={`${tabsId}-tab-${activeTab}`}
                    >
                    {loading ? (
                        <FullPageLoader />
                    ) : activeTab === 'shares' ? (
                        shares.length === 0 ? (
                            <div className={styles.empty}>
                                <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                    <circle cx="18" cy="5" r="3" />
                                    <circle cx="6" cy="12" r="3" />
                                    <circle cx="18" cy="19" r="3" />
                                    <line x1="8.59" y1="13.51" x2="15.42" y2="17.49" />
                                    <line x1="15.41" y1="6.51" x2="8.59" y2="10.49" />
                                </svg>
                                <p>No shared links yet</p>
                                <span>Share any file or folder from Storage, or encrypt a fresh local file in your browser to create a Zero-Knowledge (#key=) link.</span>
                                <button
                                    type="button"
                                    className={styles.emptyActionBtn}
                                    onClick={() => setZkShareModalOpen(true)}
                                >
                                    New ZK Share (Local File)
                                </button>
                            </div>
                        ) : (
                            <div className={styles.list}>
                                <div className={styles.header}>
                                    <span>Item</span>
                                    <span>Downloads</span>
                                    <span>Expires</span>
                                    <span className={styles.actionsHeader}>Actions</span>
                                </div>
                                {shares.map((share) => {
                                    const isFolder = share.share_type === 'folder';
                                    const expiry = formatExpiry(share.expires_at);
                                    const name = getShareName(share);
                                    const shareUrl = getShareUrl(share.token);
                                    return (
                                        <div key={share.id} className={styles.item}>
                                            <div className={styles.nameCell}>
                                                <span className={styles.itemIcon} title={isFolder ? 'Folder' : 'File'}>
                                                    {isFolder ? (
                                                        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                                            <path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z" />
                                                        </svg>
                                                    ) : (
                                                        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                                            <path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" />
                                                            <polyline points="13 2 13 9 20 9" />
                                                        </svg>
                                                    )}
                                                </span>
                                                <span className={styles.itemName} title={name}>{name}</span>
                                                {share.is_zk && (
                                                    <span
                                                        className={styles.microTag}
                                                        title="Zero-Knowledge link — #key= decryption fragment is not stored on the server"
                                                    >
                                                        ZK
                                                    </span>
                                                )}
                                                {share.burn_after_read && (
                                                    <span className={styles.microTag} title="Burn after read — self-destructs after 1 download">
                                                        BURN
                                                    </span>
                                                )}
                                                {share.has_password && (
                                                    <span className={styles.lockIcon} title="Password protected">
                                                        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                                            <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                                                            <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                                                        </svg>
                                                    </span>
                                                )}
                                            </div>

                                            <div className={styles.monoMetaCell}>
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
                            <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                <polyline points="22 12 16 12 14 15 10 15 8 12 2 12" />
                                <path d="M5.45 5.11L2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z" />
                            </svg>
                            <p>No Drop-Boxes yet</p>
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
                                <span className={styles.actionsHeader}>Actions</span>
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
                                                <span className={styles.itemName} title={db.title}>
                                                    {db.title}
                                                </span>
                                                <span
                                                    className={`${styles.statusInline} ${db.is_active ? styles.statusActive : styles.statusPaused}`}
                                                >
                                                    <span className={styles.statusDot} aria-hidden="true" />
                                                    <span>{db.is_active ? 'Active' : 'Paused'}</span>
                                                </span>
                                                {db.is_pq_encrypted && (
                                                    <span
                                                        className={styles.microTag}
                                                        title="X25519 + ML-KEM-768 offline key"
                                                    >
                                                        PQ
                                                    </span>
                                                )}
                                                {db.has_password && (
                                                    <span className={styles.lockIcon} title="Password protected">
                                                        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                                            <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                                                            <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                                                        </svg>
                                                    </span>
                                                )}
                                            </div>
                                            <div className={styles.dropSubMeta}>
                                                <span className={styles.pathText} title={db.folder_path}>
                                                    {db.folder_path}
                                                </span>
                                                {db.is_pq_encrypted && db.pq_fingerprint && (
                                                    <>
                                                        <span className={styles.subSep} aria-hidden="true">·</span>
                                                        <span
                                                            className={styles.fpText}
                                                            title={`Offline PQ key fingerprint: ${db.pq_fingerprint}`}
                                                        >
                                                            fp:{db.pq_fingerprint}
                                                        </span>
                                                    </>
                                                )}
                                                {db.description && (
                                                    <>
                                                        <span className={styles.subSep} aria-hidden="true">·</span>
                                                        <span className={styles.dropDesc} title={db.description}>
                                                            {db.description}
                                                        </span>
                                                    </>
                                                )}
                                            </div>
                                        </div>

                                        <div className={styles.monoMetaCell}>
                                            {db.upload_count}
                                            {db.max_files > 0 ? ` / ${db.max_files}` : ' / ∞'}
                                        </div>

                                        <div className={styles.quotaCell}>
                                            <span className={styles.quotaText}>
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
                </div>

            {zkShareModalOpen && (
                <Suspense fallback={null}>
                    <ShareModal
                        isOpen={true}
                        initialLocalZK={true}
                        onClose={() => setZkShareModalOpen(false)}
                        onCreated={(newShare) => {
                            setShares((prev) => [newShare, ...prev]);
                        }}
                    />
                </Suspense>
            )}

            {dropBoxModalOpen && (
                <Suspense fallback={null}>
                    <DropBoxModal
                        isOpen={true}
                        onClose={() => setDropBoxModalOpen(false)}
                        defaultFolderPath="/"
                        onCreated={(newDropBox) => {
                            setDropBoxes((prev) => [newDropBox, ...prev]);
                        }}
                    />
                </Suspense>
            )}

            {qrTarget && (
                <div className={styles.qrOverlay} role="presentation" onClick={closeQrModal}>
                    <div
                        ref={qrModalRef}
                        className={styles.qrModal}
                        role="dialog"
                        aria-modal="true"
                        aria-labelledby={qrTitleId}
                        onClick={(e) => e.stopPropagation()}
                    >
                        <div className={styles.qrModalHeader}>
                            <h3 id={qrTitleId} title={qrTarget.title}>{qrTarget.title}</h3>
                            <button type="button" onClick={closeQrModal} aria-label="Close">
                                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
                                    <path d="M18 6L6 18M6 6L18 18" strokeLinecap="round" strokeLinejoin="round" />
                                </svg>
                            </button>
                        </div>
                        <div className={styles.qrBox}>
                            <QRCodeSVG
                                value={qrTarget.url}
                                size={184}
                                bgColor="#FFFFFF"
                                fgColor="#0A0A0A"
                                level="M"
                                title={`QR code for ${qrTarget.title}`}
                            />
                        </div>
                        <div className={styles.qrLinkRow}>
                            <input
                                readOnly
                                aria-label="Share link URL"
                                value={qrTarget.url}
                                onFocus={(e) => e.currentTarget.select()}
                            />
                            <button type="button" onClick={() => void copyUrl(qrTarget.url)}>Copy</button>
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
}

