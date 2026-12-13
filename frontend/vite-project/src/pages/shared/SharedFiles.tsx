import { useEffect, useState } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import { shareService } from '../../services/shareService';
import type { SharedFile } from '../../services/shareService';
import ToolBar from '../../elements/toolBar/toolbar';
import SearchBar from '../../elements/searchBar/searchbar';
import styles from './sharedFiles.module.scss';
import FullPageLoader from '../../elements/FullPageLoader/FullPageLoader';
import { useToast } from '../../contexts/toastContext';

export default function SharedFiles() {
    const [shares, setShares] = useState<SharedFile[]>([]);
    const [loading, setLoading] = useState(true);
    const [qrShare, setQrShare] = useState<SharedFile | null>(null);
    const { addToast } = useToast();

    useEffect(() => {
        loadShares();
    }, []);

    const loadShares = async () => {
        try {
            setLoading(true);
            const data = await shareService.listShares();
            setShares(data);
        } catch (error) {
            console.error('Failed to load shared files:', error);
            addToast('Failed to load shared links', 'error');
        } finally {
            setLoading(false);
        }
    };

    const handleRevoke = async (token: string) => {
        if (!confirm('Are you sure you want to revoke this share link? It will stop working immediately.')) return;

        try {
            await shareService.revokeShare(token);
            setShares((prev) => prev.filter((s) => s.token !== token));
            if (qrShare?.token === token) setQrShare(null);
            addToast('Share link revoked', 'success');
        } catch (error) {
            console.error('Failed to revoke share:', error);
            addToast('Failed to revoke share', 'error');
        }
    };

    const getShareUrl = (token: string) => `${window.location.origin}/share/${token}`;

    const getShareName = (share: SharedFile) => {
        if (share.share_type === 'folder') {
            return share.folder_name || share.folder_path || 'Folder';
        }
        return share.file?.original_name || 'Unknown file';
    };

    const copyLink = async (token: string) => {
        const url = getShareUrl(token);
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
                        <h1 className={styles.title}>Shared Files</h1>
                        <span className={styles.countBadge}>{shares.length} active</span>
                    </div>

                    {loading ? (
                        <FullPageLoader />
                    ) : shares.length === 0 ? (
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
                                return (
                                    <div key={share.id} className={styles.item}>
                                        <div className={styles.nameCell}>
                                            <span className={`${styles.typeBadge} ${isFolder ? styles.folderBadge : styles.fileBadge}`}>
                                                {isFolder ? 'Folder' : 'File'}
                                            </span>
                                            <span className={styles.itemName} title={name}>{name}</span>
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
                                            <button type="button" onClick={() => copyLink(share.token)} className={styles.linkBtn}>
                                                Copy Link
                                            </button>
                                            <button
                                                type="button"
                                                onClick={() => setQrShare(share)}
                                                className={styles.qrBtn}
                                                title="Show QR Code"
                                            >
                                                QR
                                            </button>
                                            <button type="button" onClick={() => handleRevoke(share.token)} className={styles.revokeBtn}>
                                                Revoke
                                            </button>
                                        </div>
                                    </div>
                                );
                            })}
                        </div>
                    )}
                </div>
            </ToolBar>

            {qrShare && (
                <div className={styles.qrOverlay} onClick={() => setQrShare(null)}>
                    <div className={styles.qrModal} onClick={(e) => e.stopPropagation()}>
                        <div className={styles.qrModalHeader}>
                            <h3 title={getShareName(qrShare)}>{getShareName(qrShare)}</h3>
                            <button type="button" onClick={() => setQrShare(null)} aria-label="Close">
                                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                                    <path d="M18 6L6 18M6 6L18 18" strokeLinecap="round" strokeLinejoin="round" />
                                </svg>
                            </button>
                        </div>
                        <div className={styles.qrBox}>
                            <QRCodeSVG
                                value={getShareUrl(qrShare.token)}
                                size={192}
                                bgColor="#FFFFFF"
                                fgColor="#1E1E1E"
                                level="M"
                            />
                        </div>
                        <div className={styles.qrLinkRow}>
                            <input readOnly value={getShareUrl(qrShare.token)} onFocus={(e) => e.currentTarget.select()} />
                            <button type="button" onClick={() => copyLink(qrShare.token)}>Copy</button>
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
}
