import { useState, useEffect } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import { dropboxService } from '../../services/dropboxService';
import type { DropBox } from '../../services/dropboxService';
import { fileService } from '../../services/fileService';
import { normalizePath } from '../../utils/pathUtils';
import { useToast } from '../../contexts/toastContext';
import styles from './dropBoxModal.module.scss';

interface DropBoxModalProps {
    isOpen: boolean;
    onClose: () => void;
    defaultFolderPath?: string;
    onCreated?: (dropBox: DropBox) => void;
}

type ExpiryPreset = '1h' | '24h' | '7d' | '30d' | 'never';

const EXPIRY_OPTIONS: Array<{ key: ExpiryPreset; label: string; hours: number | null }> = [
    { key: '1h', label: '1h', hours: 1 },
    { key: '24h', label: '24h', hours: 24 },
    { key: '7d', label: '7d', hours: 24 * 7 },
    { key: '30d', label: '30d', hours: 24 * 30 },
    { key: 'never', label: 'Never', hours: null },
];

const MB = 1024 * 1024;
const GB = 1024 * MB;

const MAX_FILE_SIZE_OPTIONS: Array<{ label: string; bytes: number }> = [
    { label: '50 MB', bytes: 50 * MB },
    { label: '100 MB', bytes: 100 * MB },
    { label: '500 MB', bytes: 500 * MB },
    { label: '1 GB', bytes: 1 * GB },
];

const MAX_TOTAL_SIZE_OPTIONS: Array<{ label: string; bytes: number }> = [
    { label: '500 MB', bytes: 500 * MB },
    { label: '1 GB', bytes: 1 * GB },
    { label: '5 GB', bytes: 5 * GB },
];

export default function DropBoxModal({
    isOpen,
    onClose,
    defaultFolderPath = '/',
    onCreated,
}: DropBoxModalProps) {
    const [loading, setLoading] = useState(false);
    const [title, setTitle] = useState('');
    const [description, setDescription] = useState('');
    const [folderPath, setFolderPath] = useState(defaultFolderPath || '/');
    const [password, setPassword] = useState('');
    const [showPassword, setShowPassword] = useState(false);
    const [expiryPreset, setExpiryPreset] = useState<ExpiryPreset>('7d');
    const [maxFileSize, setMaxFileSize] = useState<number>(100 * MB);
    const [maxTotalSize, setMaxTotalSize] = useState<number>(1 * GB);
    const [maxFiles, setMaxFiles] = useState<string>('');
    const [createdDropBox, setCreatedDropBox] = useState<DropBox | null>(null);
    const [dropUrl, setDropUrl] = useState<string | null>(null);
    const [copied, setCopied] = useState(false);
    const { addToast } = useToast();

    useEffect(() => {
        if (isOpen) {
            const normalizedDefault = normalizePath(defaultFolderPath || '/');
            const folderSegments = normalizedDefault.split('/').filter(Boolean);
            const suggestedTitle =
                folderSegments.length > 0 ? `${folderSegments[folderSegments.length - 1]} Uploads` : '';
            setTitle(suggestedTitle);
            setDescription('');
            setFolderPath(normalizedDefault);
            setPassword('');
            setShowPassword(false);
            setExpiryPreset('7d');
            setMaxFileSize(100 * MB);
            setMaxTotalSize(1 * GB);
            setMaxFiles('');
            setCreatedDropBox(null);
            setDropUrl(null);
            setCopied(false);
        }
    }, [isOpen, defaultFolderPath]);

    if (!isOpen) return null;

    const handleSelectMaxFileSize = (bytes: number) => {
        setMaxFileSize(bytes);
        if (maxTotalSize < bytes) {
            const nextTotal = MAX_TOTAL_SIZE_OPTIONS.find((o) => o.bytes >= bytes);
            if (nextTotal) {
                setMaxTotalSize(nextTotal.bytes);
            }
        }
    };

    const handleSelectMaxTotalSize = (bytes: number) => {
        setMaxTotalSize(bytes);
        if (maxFileSize > bytes) {
            const matchingFile = [...MAX_FILE_SIZE_OPTIONS].reverse().find((o) => o.bytes <= bytes);
            if (matchingFile) {
                setMaxFileSize(matchingFile.bytes);
            }
        }
    };

    const handleSubmit = async (e: React.FormEvent) => {
        e.preventDefault();
        const trimmedTitle = title.trim();
        if (!trimmedTitle) {
            addToast('Please enter a Drop-Box title', 'warning');
            return;
        }

        setLoading(true);
        try {
            const parsedMaxFiles = maxFiles.trim() ? parseInt(maxFiles, 10) : undefined;
            const validMaxFiles = parsedMaxFiles && parsedMaxFiles > 0 ? parsedMaxFiles : undefined;

            const chosenExpiry = EXPIRY_OPTIONS.find((o) => o.key === expiryPreset);
            let expiresAt: string | undefined;
            if (chosenExpiry && chosenExpiry.hours !== null) {
                expiresAt = new Date(Date.now() + chosenExpiry.hours * 3600 * 1000).toISOString();
            }

            const normalizedFolder = normalizePath(folderPath.trim() || '/');

            const response = await dropboxService.createDropBox({
                title: trimmedTitle,
                ...(description.trim() ? { description: description.trim() } : {}),
                folder_path: normalizedFolder,
                ...(password.trim() ? { password: password.trim() } : {}),
                max_file_size: maxFileSize,
                max_total_size: maxTotalSize,
                ...(validMaxFiles ? { max_files: validMaxFiles } : {}),
                ...(expiresAt ? { expires_at: expiresAt } : {}),
            });

            const url = `${window.location.origin}/drop/${response.token}`;
            setCreatedDropBox(response);
            setDropUrl(url);
            onCreated?.(response);
            addToast('Drop-Box created', 'success');
        } catch (error: unknown) {
            console.error('Failed to create drop-box:', error);
            const msg =
                (error as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Failed to create Drop-Box';
            addToast(msg, 'error');
        } finally {
            setLoading(false);
        }
    };

    const copyToClipboard = async () => {
        if (!dropUrl) return;
        try {
            if (navigator.clipboard && navigator.clipboard.writeText) {
                await navigator.clipboard.writeText(dropUrl);
            } else {
                const textArea = document.createElement('textarea');
                textArea.value = dropUrl;
                textArea.style.position = 'fixed';
                textArea.style.left = '-9999px';
                document.body.appendChild(textArea);
                textArea.select();
                document.execCommand('copy');
                document.body.removeChild(textArea);
            }
            setCopied(true);
            addToast('Drop-Box link copied to clipboard', 'success');
            setTimeout(() => setCopied(false), 2000);
        } catch {
            addToast('Failed to copy link', 'error');
        }
    };

    return (
        <div className={styles.overlay} onClick={onClose}>
            <div className={styles.modal} onClick={(e) => e.stopPropagation()}>
                <div className={styles.header}>
                    <div className={styles.titleWrap}>
                        <span className={styles.typeBadge}>Drop-Box</span>
                        <h2>{dropUrl ? 'Drop-Box Ready' : 'New Drop-Box'}</h2>
                    </div>
                    <button type="button" className={styles.closeButton} onClick={onClose} aria-label="Close">
                        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                            <path d="M18 6L6 18M6 6L18 18" strokeLinecap="round" strokeLinejoin="round" />
                        </svg>
                    </button>
                </div>

                {!dropUrl ? (
                    <form onSubmit={handleSubmit}>
                        <div className={styles.content}>
                            <div className={styles.field}>
                                <label htmlFor="dropbox-title">Title</label>
                                <input
                                    id="dropbox-title"
                                    type="text"
                                    maxLength={120}
                                    placeholder="e.g. Client Documents"
                                    value={title}
                                    onChange={(e) => setTitle(e.target.value)}
                                    required
                                    autoFocus
                                />
                            </div>

                            <div className={styles.field}>
                                <label htmlFor="dropbox-desc">Description (optional)</label>
                                <textarea
                                    id="dropbox-desc"
                                    rows={2}
                                    maxLength={500}
                                    placeholder="Instructions shown to uploaders"
                                    value={description}
                                    onChange={(e) => setDescription(e.target.value)}
                                />
                            </div>

                            <div className={styles.field}>
                                <label htmlFor="dropbox-folder">Target Folder Path</label>
                                <input
                                    id="dropbox-folder"
                                    type="text"
                                    placeholder="/"
                                    value={folderPath}
                                    onChange={(e) => setFolderPath(e.target.value)}
                                    required
                                />
                            </div>

                            <div className={styles.field}>
                                <label htmlFor="dropbox-password">Password Protection (optional)</label>
                                <div className={styles.inputWrap}>
                                    <input
                                        id="dropbox-password"
                                        type={showPassword ? 'text' : 'password'}
                                        placeholder="Leave empty for open upload link"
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
                                <div className={styles.presetsRow5}>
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

                            <div className={styles.field}>
                                <label>Max File Size</label>
                                <div className={styles.presetsRow4}>
                                    {MAX_FILE_SIZE_OPTIONS.map((opt) => (
                                        <button
                                            key={opt.label}
                                            type="button"
                                            className={`${styles.presetBtn} ${maxFileSize === opt.bytes ? styles.presetActive : ''}`}
                                            onClick={() => handleSelectMaxFileSize(opt.bytes)}
                                        >
                                            {opt.label}
                                        </button>
                                    ))}
                                </div>
                            </div>

                            <div className={styles.field}>
                                <label>Max Total Size</label>
                                <div className={styles.presetsRow3}>
                                    {MAX_TOTAL_SIZE_OPTIONS.map((opt) => (
                                        <button
                                            key={opt.label}
                                            type="button"
                                            className={`${styles.presetBtn} ${maxTotalSize === opt.bytes ? styles.presetActive : ''}`}
                                            onClick={() => handleSelectMaxTotalSize(opt.bytes)}
                                        >
                                            {opt.label}
                                        </button>
                                    ))}
                                </div>
                            </div>

                            <div className={styles.field}>
                                <label htmlFor="dropbox-max-files">Max Files (optional)</label>
                                <input
                                    id="dropbox-max-files"
                                    type="number"
                                    min="1"
                                    placeholder="Unlimited"
                                    value={maxFiles}
                                    onChange={(e) => setMaxFiles(e.target.value)}
                                />
                            </div>
                        </div>

                        <div className={styles.actions}>
                            <button type="button" className={styles.cancelButton} onClick={onClose}>
                                Cancel
                            </button>
                            <button type="submit" className={styles.submitButton} disabled={loading}>
                                {loading ? 'Creating...' : 'Create Drop-Box'}
                            </button>
                        </div>
                    </form>
                ) : (
                    <div className={styles.result}>
                        <div className={styles.qrSection}>
                            <div className={styles.qrBox}>
                                <QRCodeSVG
                                    value={dropUrl}
                                    size={168}
                                    bgColor="#FFFFFF"
                                    fgColor="#1E1E1E"
                                    level="M"
                                />
                            </div>
                            <span className={styles.qrHint}>Anyone with this link can upload — folder contents stay private</span>
                        </div>

                        <div className={styles.metaPills}>
                            <span className={styles.pill}>{createdDropBox?.folder_path || folderPath}</span>
                            {createdDropBox?.has_password && (
                                <span className={styles.pill}>Password protected</span>
                            )}
                            <span className={styles.pill}>
                                Max file {fileService.formatFileSize(createdDropBox?.max_file_size || maxFileSize)}
                            </span>
                            <span className={styles.pill}>
                                Total {fileService.formatFileSize(createdDropBox?.max_total_size || maxTotalSize)}
                            </span>
                            {createdDropBox && createdDropBox.max_files > 0 && (
                                <span className={styles.pill}>Max {createdDropBox.max_files} files</span>
                            )}
                            {createdDropBox?.expires_at && (
                                <span className={styles.pill}>
                                    Expires {new Date(createdDropBox.expires_at).toLocaleDateString()}
                                </span>
                            )}
                        </div>

                        <div className={styles.linkGroup}>
                            <input readOnly value={dropUrl} onFocus={(e) => e.currentTarget.select()} />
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
