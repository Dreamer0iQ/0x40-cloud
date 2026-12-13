import { useState, useEffect } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import { shareService } from '../../services/shareService';
import type { SharedFile } from '../../services/shareService';
import styles from './shareModal.module.scss';
import type { FileMetadata } from '../../types/file';
import { useToast } from '../../contexts/toastContext';

interface ShareModalProps {
    isOpen: boolean;
    onClose: () => void;
    file?: FileMetadata | null;
    folderPath?: string | null;
    folderName?: string | null;
}

type ExpiryPreset = '1h' | '24h' | '7d' | '30d' | 'never';

const EXPIRY_OPTIONS: Array<{ key: ExpiryPreset; label: string; hours: number | null }> = [
    { key: '1h', label: '1h', hours: 1 },
    { key: '24h', label: '24h', hours: 24 },
    { key: '7d', label: '7d', hours: 24 * 7 },
    { key: '30d', label: '30d', hours: 24 * 30 },
    { key: 'never', label: 'Never', hours: null },
];

export default function ShareModal({ isOpen, onClose, file, folderPath, folderName }: ShareModalProps) {
    const [loading, setLoading] = useState(false);
    const [password, setPassword] = useState('');
    const [showPassword, setShowPassword] = useState(false);
    const [downloadLimit, setDownloadLimit] = useState<string>('');
    const [expiryPreset, setExpiryPreset] = useState<ExpiryPreset>('never');
    const [allowPreview, setAllowPreview] = useState(true);
    const [burnAfterRead, setBurnAfterRead] = useState(false);
    const [createdShare, setCreatedShare] = useState<SharedFile | null>(null);
    const [shareUrl, setShareUrl] = useState<string | null>(null);
    const [copied, setCopied] = useState(false);
    const { addToast } = useToast();

    const isFolder = !file && !!folderPath;
    const targetTitle = file ? file.original_name : folderName || folderPath || 'Folder';

    useEffect(() => {
        if (isOpen) {
            setShareUrl(null);
            setCreatedShare(null);
            setPassword('');
            setShowPassword(false);
            setDownloadLimit('');
            setExpiryPreset('never');
            setAllowPreview(true);
            setBurnAfterRead(false);
            setCopied(false);
        }
    }, [isOpen, file?.id, folderPath]);

    if (!isOpen || (!file && !folderPath)) return null;

    const handleToggleBurnAfterRead = (checked: boolean) => {
        setBurnAfterRead(checked);
        if (checked) {
            setDownloadLimit('1');
            setAllowPreview(false);
        } else {
            setDownloadLimit('');
            setAllowPreview(true);
        }
    };

    const handleSubmit = async () => {
        setLoading(true);
        try {
            const parsedLimit = downloadLimit.trim() ? parseInt(downloadLimit, 10) : undefined;
            const limit = burnAfterRead
                ? 1
                : parsedLimit && parsedLimit > 0
                    ? parsedLimit
                    : undefined;

            const chosenExpiry = EXPIRY_OPTIONS.find((o) => o.key === expiryPreset);
            let expiresAt: string | undefined = undefined;
            if (chosenExpiry && chosenExpiry.hours !== null) {
                const date = new Date(Date.now() + chosenExpiry.hours * 3600 * 1000);
                expiresAt = date.toISOString();
            }

            const payload = {
                ...(password.trim() ? { password: password.trim() } : {}),
                ...(limit ? { limit } : {}),
                ...(expiresAt ? { expires_at: expiresAt } : {}),
                allow_preview: burnAfterRead ? false : allowPreview,
                burn_after_read: burnAfterRead,
            };

            const response = isFolder
                ? await shareService.createFolderShare({ path: folderPath!, ...payload })
                : await shareService.createShare(file!.id, payload);

            const url = `${window.location.origin}/share/${response.token}`;
            setCreatedShare(response);
            setShareUrl(url);
            addToast('Share link created', 'success');
        } catch (error: unknown) {
            console.error('Failed to create share:', error);
            const msg =
                (error as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Failed to create share link';
            addToast(msg, 'error');
        } finally {
            setLoading(false);
        }
    };

    const copyToClipboard = async () => {
        if (!shareUrl) return;
        try {
            if (navigator.clipboard && navigator.clipboard.writeText) {
                await navigator.clipboard.writeText(shareUrl);
            } else {
                const textArea = document.createElement('textarea');
                textArea.value = shareUrl;
                textArea.style.position = 'fixed';
                textArea.style.left = '-9999px';
                document.body.appendChild(textArea);
                textArea.select();
                document.execCommand('copy');
                document.body.removeChild(textArea);
            }
            setCopied(true);
            addToast('Link copied to clipboard', 'success');
            setTimeout(() => setCopied(false), 2000);
        } catch {
            addToast('Failed to copy link', 'error');
        }
    };

    const isBurnResult = !!(createdShare?.burn_after_read ?? burnAfterRead);

    return (
        <div className={styles.overlay} onClick={onClose}>
            <div className={styles.modal} onClick={(e) => e.stopPropagation()}>
                <div className={styles.header}>
                    <div className={styles.titleWrap}>
                        <span className={styles.typeBadge}>{isFolder ? 'Folder' : 'File'}</span>
                        <h2 title={targetTitle}>Share "{targetTitle}"</h2>
                    </div>
                    <button className={styles.closeButton} onClick={onClose} aria-label="Close">
                        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                            <path d="M18 6L6 18M6 6L18 18" strokeLinecap="round" strokeLinejoin="round" />
                        </svg>
                    </button>
                </div>

                {!shareUrl ? (
                    <>
                        <div className={styles.content}>
                            <div className={styles.field}>
                                <label htmlFor="share-password">Password Protection (optional)</label>
                                <div className={styles.inputWrap}>
                                    <input
                                        id="share-password"
                                        type={showPassword ? 'text' : 'password'}
                                        placeholder="Leave empty for public link"
                                        value={password}
                                        onChange={(e) => setPassword(e.target.value)}
                                        autoComplete="new-password"
                                    />
                                    {password && (
                                        <button
                                            type="button"
                                            className={styles.eyeBtn}
                                            onClick={() => setShowPassword(!showPassword)}
                                            aria-label="Toggle password visibility"
                                        >
                                            {showPassword ? 'Hide' : 'Show'}
                                        </button>
                                    )}
                                </div>
                            </div>

                            <div className={styles.field}>
                                <label>Expires In</label>
                                <div className={styles.presetsRow}>
                                    {EXPIRY_OPTIONS.map((opt) => (
                                        <button
                                            key={opt.key}
                                            type="button"
                                            className={`${styles.presetBtn} ${expiryPreset === opt.key ? styles.presetActive : ''}`}
                                            onClick={() => setExpiryPreset(opt.key)}
                                        >
                                            {opt.label}
                                        </button>
                                    ))}
                                </div>
                            </div>

                            <label className={`${styles.toggleRow} ${burnAfterRead ? styles.burnRowActive : ''}`}>
                                <div className={styles.toggleInfo}>
                                    <span className={styles.toggleTitle}>Burn after read</span>
                                    <span className={styles.toggleDesc}>Self-destructs after 1 download; disables online preview</span>
                                </div>
                                <input
                                    type="checkbox"
                                    checked={burnAfterRead}
                                    onChange={(e) => handleToggleBurnAfterRead(e.target.checked)}
                                    className={styles.toggleInput}
                                />
                                <span className={`${styles.toggleTrack} ${styles.burnTrack}`} />
                            </label>

                            <div className={styles.field}>
                                <label htmlFor="share-limit">Download Limit (optional)</label>
                                <input
                                    id="share-limit"
                                    type="number"
                                    min="1"
                                    placeholder="Unlimited"
                                    value={downloadLimit}
                                    onChange={(e) => setDownloadLimit(e.target.value)}
                                    disabled={burnAfterRead}
                                />
                            </div>

                            <label className={`${styles.toggleRow} ${burnAfterRead ? styles.toggleDisabled : ''}`}>
                                <div className={styles.toggleInfo}>
                                    <span className={styles.toggleTitle}>Allow Online Preview</span>
                                    <span className={styles.toggleDesc}>Visitors can view media and documents before downloading</span>
                                </div>
                                <input
                                    type="checkbox"
                                    checked={allowPreview}
                                    onChange={(e) => setAllowPreview(e.target.checked)}
                                    disabled={burnAfterRead}
                                    className={styles.toggleInput}
                                />
                                <span className={styles.toggleTrack} />
                            </label>
                        </div>

                        <div className={styles.actions}>
                            <button type="button" className={styles.cancelButton} onClick={onClose}>
                                Cancel
                            </button>
                            <button
                                type="button"
                                className={styles.submitButton}
                                onClick={handleSubmit}
                                disabled={loading}
                            >
                                {loading ? 'Creating...' : 'Create Link'}
                            </button>
                        </div>
                    </>
                ) : (
                    <div className={styles.result}>
                        <div className={styles.qrSection}>
                            <div className={styles.qrBox}>
                                <QRCodeSVG
                                    value={shareUrl}
                                    size={168}
                                    bgColor="#FFFFFF"
                                    fgColor="#1E1E1E"
                                    level="M"
                                />
                            </div>
                            <span className={styles.qrHint}>Scan QR code to open link</span>
                        </div>

                        <div className={styles.metaPills}>
                            {isBurnResult && (
                                <span className={`${styles.pill} ${styles.burnPill}`}>Burn after read</span>
                            )}
                            {(createdShare?.has_password || password.trim()) && (
                                <span className={styles.pill}>Password protected</span>
                            )}
                            {createdShare?.expires_at && (
                                <span className={styles.pill}>
                                    Expires {new Date(createdShare.expires_at).toLocaleDateString()}
                                </span>
                            )}
                            {createdShare?.limit && (
                                <span className={styles.pill}>
                                    Max {createdShare.limit} download{createdShare.limit === 1 ? '' : 's'}
                                </span>
                            )}
                            <span className={styles.pill}>
                                {allowPreview && !isBurnResult ? 'Preview on' : 'Download only'}
                            </span>
                        </div>

                        <div className={styles.linkGroup}>
                            <input readOnly value={shareUrl} onFocus={(e) => e.currentTarget.select()} />
                            <button type="button" onClick={copyToClipboard}>
                                {copied ? 'Copied!' : 'Copy'}
                            </button>
                        </div>

                        <div className={styles.actions}>
                            <button type="button" className={styles.submitButton} onClick={onClose}>
                                Done
                            </button>
                        </div>
                    </div>
                )}
            </div>
        </div>
    );
}
