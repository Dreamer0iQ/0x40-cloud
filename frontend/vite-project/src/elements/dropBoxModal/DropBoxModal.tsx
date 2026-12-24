import { useState, useEffect, useId, useRef } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import { dropboxService } from '../../services/dropboxService';
import type { DropBox } from '../../services/dropboxService';
import { fileService } from '../../services/fileService';
import { normalizePath } from '../../utils/pathUtils';
import { copyTextToClipboard } from '../../utils/clipboard';
import { useDialogA11y } from '../../hooks/useDialogA11y';
import { useToast } from '../../contexts/useToast';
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
    const [pqSectionOpen, setPqSectionOpen] = useState(false);
    const [pqPublicKey, setPqPublicKey] = useState('');
    const [createdDropBox, setCreatedDropBox] = useState<DropBox | null>(null);
    const [dropUrl, setDropUrl] = useState<string | null>(null);
    const [copied, setCopied] = useState(false);
    const { addToast } = useToast();
    const modalRef = useRef<HTMLDivElement>(null);
    const titleId = useId();
    const expiryLabelId = useId();
    const maxFileLabelId = useId();
    const maxTotalLabelId = useId();

    useDialogA11y({
        isOpen,
        containerRef: modalRef,
        onClose,
        closeOnEscape: !loading,
    });

    useEffect(() => {
        setPassword('');
        setShowPassword(false);
        setPqPublicKey('');
        setCreatedDropBox(null);
        setDropUrl(null);
        setCopied(false);
        if (isOpen) {
            const normalizedDefault = normalizePath(defaultFolderPath || '/');
            const folderSegments = normalizedDefault.split('/').filter(Boolean);
            const suggestedTitle =
                folderSegments.length > 0 ? `${folderSegments[folderSegments.length - 1]} Uploads` : '';
            setTitle(suggestedTitle);
            setDescription('');
            setFolderPath(normalizedDefault);
            setExpiryPreset('7d');
            setMaxFileSize(100 * MB);
            setMaxTotalSize(1 * GB);
            setMaxFiles('');
            setPqSectionOpen(false);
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

        const trimmedPqKey = pqPublicKey.trim();
        if (trimmedPqKey && !trimmedPqKey.startsWith('0x40_pqpub_')) {
            addToast('Post-Quantum public key must start with "0x40_pqpub_"', 'warning');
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
            const trimmedPassword = password.trim();

            const response = await dropboxService.createDropBox({
                title: trimmedTitle,
                ...(description.trim() ? { description: description.trim() } : {}),
                folder_path: normalizedFolder,
                ...(trimmedPassword ? { password: trimmedPassword } : {}),
                ...(trimmedPqKey ? { pq_public_key: trimmedPqKey } : {}),
                max_file_size: maxFileSize,
                max_total_size: maxTotalSize,
                ...(validMaxFiles ? { max_files: validMaxFiles } : {}),
                ...(expiresAt ? { expires_at: expiresAt } : {}),
            });

            const url = `${window.location.origin}/drop/${response.token}`;
            setPassword('');
            setShowPassword(false);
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
        const ok = await copyTextToClipboard(dropUrl);
        if (ok) {
            setCopied(true);
            addToast('Drop-Box link copied to clipboard', 'success');
            setTimeout(() => setCopied(false), 2000);
        } else {
            addToast('Failed to copy link', 'error');
        }
    };

    return (
        <div
            className={styles.overlay}
            onClick={() => {
                if (!loading) onClose();
            }}
            role="presentation"
        >
            <div
                ref={modalRef}
                className={styles.modal}
                role="dialog"
                aria-modal="true"
                aria-labelledby={titleId}
                onClick={(e) => e.stopPropagation()}
            >
                <div className={styles.header}>
                    <div className={styles.titleWrap}>
                        <span className={styles.typeBadge}>Drop-Box</span>
                        <h2 id={titleId}>{dropUrl ? 'Drop-Box Ready' : 'New Drop-Box'}</h2>
                    </div>
                    <button
                        type="button"
                        className={styles.closeButton}
                        onClick={onClose}
                        disabled={loading}
                        aria-label="Close"
                    >
                        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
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
                                            aria-label={showPassword ? 'Hide password' : 'Show password'}
                                            aria-pressed={showPassword}
                                        >
                                            {showPassword ? 'Hide' : 'Show'}
                                        </button>
                                    )}
                                </div>
                            </div>

                            <div className={styles.field}>
                                <span id={expiryLabelId} className={styles.fieldLabel}>Expires In</span>
                                <div className={styles.presetsRow5} role="group" aria-labelledby={expiryLabelId}>
                                    {EXPIRY_OPTIONS.map((opt) => (
                                        <button
                                            key={opt.key}
                                            type="button"
                                            className={`${styles.presetBtn} ${expiryPreset === opt.key ? styles.presetActive : ''}`}
                                            onClick={() => setExpiryPreset(opt.key)}
                                            aria-pressed={expiryPreset === opt.key}
                                        >
                                            {opt.label}
                                        </button>
                                    ))}
                                </div>
                            </div>

                            <div className={styles.field}>
                                <span id={maxFileLabelId} className={styles.fieldLabel}>Max File Size</span>
                                <div className={styles.presetsRow4} role="group" aria-labelledby={maxFileLabelId}>
                                    {MAX_FILE_SIZE_OPTIONS.map((opt) => (
                                        <button
                                            key={opt.label}
                                            type="button"
                                            className={`${styles.presetBtn} ${maxFileSize === opt.bytes ? styles.presetActive : ''}`}
                                            onClick={() => handleSelectMaxFileSize(opt.bytes)}
                                            aria-pressed={maxFileSize === opt.bytes}
                                        >
                                            {opt.label}
                                        </button>
                                    ))}
                                </div>
                            </div>

                            <div className={styles.field}>
                                <span id={maxTotalLabelId} className={styles.fieldLabel}>Max Total Size</span>
                                <div className={styles.presetsRow3} role="group" aria-labelledby={maxTotalLabelId}>
                                    {MAX_TOTAL_SIZE_OPTIONS.map((opt) => (
                                        <button
                                            key={opt.label}
                                            type="button"
                                            className={`${styles.presetBtn} ${maxTotalSize === opt.bytes ? styles.presetActive : ''}`}
                                            onClick={() => handleSelectMaxTotalSize(opt.bytes)}
                                            aria-pressed={maxTotalSize === opt.bytes}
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
                                    placeholder="Default (1000)"
                                    value={maxFiles}
                                    onChange={(e) => setMaxFiles(e.target.value)}
                                />
                            </div>

                            <div className={styles.collapsibleBox}>
                                <button
                                    type="button"
                                    className={styles.collapsibleHeader}
                                    onClick={() => setPqSectionOpen((prev) => !prev)}
                                    aria-expanded={pqSectionOpen}
                                >
                                    <span className={styles.collapsibleTitle}>
                                        <span>Post-Quantum Offline Key (optional)</span>
                                        {pqPublicKey.trim() && (
                                            <span className={styles.pqConfiguredTag}>PQ</span>
                                        )}
                                    </span>
                                    <svg
                                        className={`${styles.chevron} ${pqSectionOpen ? styles.chevronOpen : ''}`}
                                        width="16"
                                        height="16"
                                        viewBox="0 0 24 24"
                                        fill="none"
                                        stroke="currentColor"
                                        strokeWidth="2"
                                        strokeLinecap="round"
                                        strokeLinejoin="round"
                                        aria-hidden="true"
                                    >
                                        <polyline points="6 9 12 15 18 9" />
                                    </svg>
                                </button>
                                {pqSectionOpen && (
                                    <div className={styles.collapsibleBody}>
                                        <label htmlFor="dropbox-pq-key" className="srOnly">
                                            Post-Quantum offline public key
                                        </label>
                                        <textarea
                                            id="dropbox-pq-key"
                                            className={styles.monoTextarea}
                                            rows={3}
                                            spellCheck={false}
                                            placeholder="0x40_pqpub_..."
                                            value={pqPublicKey}
                                            onChange={(e) => setPqPublicKey(e.target.value)}
                                        />
                                        <p className={styles.helperNote}>
                                            Generate offline with: <code>0x40 keygen</code> — files are encrypted with
                                            X25519 + ML-KEM-768. Browser-side encryption protects against leaked
                                            storage/S3/DB dumps and passive server access; defending against a
                                            root-compromised server requires the offline <code>0x40</code> CLI.
                                        </p>
                                    </div>
                                )}
                            </div>
                        </div>

                        <div className={styles.actions}>
                            <button type="button" className={styles.cancelButton} onClick={onClose} disabled={loading}>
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
                                    title={`QR code for Drop-Box upload link ${title || folderPath}`}
                                />
                            </div>
                            <span className={styles.qrHint}>Anyone with this link can upload — folder contents stay private</span>
                        </div>

                        <div className={styles.metaPills}>
                            <span className={styles.pill}>{createdDropBox?.folder_path || folderPath}</span>
                            {createdDropBox?.is_pq_encrypted && (
                                <span className={styles.pqPill}>
                                    PQ E2EE · X25519 + ML-KEM-768
                                    {createdDropBox.pq_fingerprint ? ` · fp:${createdDropBox.pq_fingerprint}` : ''}
                                </span>
                            )}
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
                            <input
                                readOnly
                                aria-label="Drop-Box link URL"
                                value={dropUrl}
                                onFocus={(e) => e.currentTarget.select()}
                            />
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
