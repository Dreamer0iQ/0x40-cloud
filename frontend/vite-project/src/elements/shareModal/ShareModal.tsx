import { useState, useEffect, useId, useRef, type ChangeEvent } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import api from '../../api/axios';
import { authService } from '../../services/authService';
import { fileService } from '../../services/fileService';
import { shareService } from '../../services/shareService';
import type { SharedFile } from '../../services/shareService';
import { wasmCrypto } from '../../utils/wasmCrypto';
import { copyTextToClipboard } from '../../utils/clipboard';
import { MAX_ZK_SHARE_PLAINTEXT_BYTES } from '../../utils/zkLimits';
import { useDialogA11y } from '../../hooks/useDialogA11y';
import styles from './shareModal.module.scss';
import type { FileMetadata } from '../../types/file';
import { useToast } from '../../contexts/useToast';
import { useAuth } from '../../contexts/useAuth';

export interface ShareModalProps {
    isOpen: boolean;
    onClose: () => void;
    file?: FileMetadata | null;
    folderPath?: string | null;
    folderName?: string | null;
    /** Open directly in local-file Zero-Knowledge (#key=) mode without an existing server file. */
    initialLocalZK?: boolean;
    /** Invoked after a share link is successfully created. */
    onCreated?: (share: SharedFile) => void;
}

type ExpiryPreset = '1h' | '24h' | '7d' | '30d' | 'never';

const EXPIRY_OPTIONS: Array<{ key: ExpiryPreset; label: string; hours: number | null }> = [
    { key: '1h', label: '1h', hours: 1 },
    { key: '24h', label: '24h', hours: 24 },
    { key: '7d', label: '7d', hours: 24 * 7 },
    { key: '30d', label: '30d', hours: 24 * 30 },
    { key: 'never', label: 'Never', hours: null },
];

function generateObjectUuid(): string {
    if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
        return crypto.randomUUID();
    }
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export default function ShareModal({
    isOpen,
    onClose,
    file,
    folderPath,
    folderName,
    initialLocalZK = false,
    onCreated,
}: ShareModalProps) {
    const [loading, setLoading] = useState(false);
    const [zkStatus, setZkStatus] = useState<string | null>(null);
    const [password, setPassword] = useState('');
    const [showPassword, setShowPassword] = useState(false);
    const [downloadLimit, setDownloadLimit] = useState<string>('');
    const [expiryPreset, setExpiryPreset] = useState<ExpiryPreset>('never');
    const [allowPreview, setAllowPreview] = useState(true);
    const [burnAfterRead, setBurnAfterRead] = useState(false);
    const [zeroKnowledge, setZeroKnowledge] = useState(initialLocalZK);
    const [localFile, setLocalFile] = useState<File | null>(null);
    const [localFileError, setLocalFileError] = useState<string | null>(null);
    const [senderNote, setSenderNote] = useState('');
    const [hadPassword, setHadPassword] = useState(false);
    const [createdShare, setCreatedShare] = useState<SharedFile | null>(null);
    const [shareUrl, setShareUrl] = useState<string | null>(null);
    const [copied, setCopied] = useState(false);
    const titleId = useId();
    const expiryLabelId = useId();
    const modalRef = useRef<HTMLDivElement>(null);
    const localFileInputRef = useRef<HTMLInputElement>(null);
    const abortControllerRef = useRef<AbortController | null>(null);
    const mountedRef = useRef(true);
    const { addToast } = useToast();
    const { user } = useAuth();

    const isFolder = !file && !!folderPath;
    const isStandaloneLocalZK = Boolean(!file && !folderPath && initialLocalZK);
    const canUseServerZK = Boolean(
        !isFolder && file && !file.is_e2ee && file.size <= MAX_ZK_SHARE_PLAINTEXT_BYTES
    );
    const canUseZK = isStandaloneLocalZK || canUseServerZK;
    const activeZkEnabled = isStandaloneLocalZK || (zeroKnowledge && canUseServerZK);
    const targetTitle = localFile
        ? localFile.name
        : file
          ? file.original_name
          : folderName || folderPath || 'Local File';
    const isDialogOpen = isOpen && Boolean(file || folderPath || initialLocalZK);

    useEffect(() => {
        mountedRef.current = true;
        return () => {
            mountedRef.current = false;
            abortControllerRef.current?.abort();
            abortControllerRef.current = null;
        };
    }, []);

    useEffect(() => {
        abortControllerRef.current?.abort();
        abortControllerRef.current = null;
        setShareUrl(null);
        setCreatedShare(null);
        setZkStatus(null);
        setPassword('');
        setShowPassword(false);
        setHadPassword(false);
        setCopied(false);
        setLocalFile(null);
        setLocalFileError(null);
        if (isOpen) {
            setDownloadLimit('');
            setExpiryPreset('never');
            setAllowPreview(true);
            setBurnAfterRead(false);
            setZeroKnowledge(Boolean(initialLocalZK));
            setSenderNote('');
        }
    }, [isOpen, file?.id, folderPath, initialLocalZK]);

    useDialogA11y({
        isOpen: isDialogOpen,
        containerRef: modalRef,
        onClose,
        closeOnEscape: !loading,
    });

    if (!isDialogOpen) return null;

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

    const handleLocalFileChange = (e: ChangeEvent<HTMLInputElement>) => {
        const picked = e.target.files?.[0];
        e.target.value = '';
        if (!picked) return;
        if (picked.size > MAX_ZK_SHARE_PLAINTEXT_BYTES) {
            setLocalFile(null);
            setLocalFileError(
                `Selected file (${fileService.formatFileSize(picked.size)}) exceeds the 100 MiB browser WASM encryption limit.`
            );
            return;
        }
        setLocalFileError(null);
        setLocalFile(picked);
        setZeroKnowledge(true);
    };

    const handleSubmit = async () => {
        if (isStandaloneLocalZK && !localFile) {
            setLocalFileError('Select a local file (<= 100 MiB) to encrypt and share.');
            return;
        }

        if (activeZkEnabled && localFile && localFile.size > MAX_ZK_SHARE_PLAINTEXT_BYTES) {
            setLocalFileError(
                `Selected file (${fileService.formatFileSize(localFile.size)}) exceeds the 100 MiB browser WASM encryption limit.`
            );
            return;
        }

        abortControllerRef.current?.abort();
        const controller = new AbortController();
        abortControllerRef.current = controller;

        setLoading(true);
        setZkStatus(null);
        setLocalFileError(null);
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

            const trimmedNote = senderNote.trim();
            const trimmedPassword = password.trim();

            if (activeZkEnabled && localFile) {
                const activeUser = user ?? (await authService.getMe());
                if (!mountedRef.current || controller.signal.aborted) return;

                setZkStatus('Reading local file for browser encryption...');
                const plainBytes = new Uint8Array(await localFile.arrayBuffer());
                if (!mountedRef.current || controller.signal.aborted) {
                    plainBytes.fill(0);
                    return;
                }

                const objectKey = `users/${activeUser.id}/zk/${generateObjectUuid()}.enc`;

                setZkStatus('Encrypting local file in browser via WebAssembly...');
                let encResult;
                try {
                    encResult = await wasmCrypto.encryptZKFile(plainBytes, objectKey, {
                        transferInput: true,
                    });
                } finally {
                    try {
                        plainBytes.fill(0);
                    } catch {
                        // Buffer may be detached after Worker transfer
                    }
                }
                if (!mountedRef.current || controller.signal.aborted) {
                    encResult.ciphertext.fill(0);
                    return;
                }

                setZkStatus('Uploading encrypted ciphertext...');
                const encryptedBlob = new Blob([encResult.ciphertext], {
                    type: 'application/octet-stream',
                });
                encResult.ciphertext.fill(0);

                const response = await shareService.createZKShare(
                    encryptedBlob,
                    {
                        object_key: objectKey,
                        original_name: localFile.name,
                        mime_type: localFile.type || 'application/octet-stream',
                        size: localFile.size,
                        ...(trimmedPassword ? { password: trimmedPassword } : {}),
                        ...(expiresAt ? { expires_at: expiresAt } : {}),
                        ...(chosenExpiry?.hours ? { expires_in_hours: chosenExpiry.hours } : {}),
                        ...(limit ? { download_limit: limit } : {}),
                        allow_preview: burnAfterRead ? false : allowPreview,
                        burn_after_read: burnAfterRead,
                        ...(trimmedNote ? { sender_note: trimmedNote } : {}),
                    },
                    controller.signal
                );
                if (!mountedRef.current || controller.signal.aborted) return;

                const url = `${window.location.origin}/share/${response.token}#key=${encodeURIComponent(encResult.keyB64)}`;
                setHadPassword(Boolean(trimmedPassword));
                setPassword('');
                setShowPassword(false);
                setCreatedShare(response);
                setShareUrl(url);
                onCreated?.(response);
                addToast('Zero-Knowledge share link created', 'success');
                return;
            }

            if (activeZkEnabled && canUseServerZK && file) {
                const activeUser = user ?? (await authService.getMe());
                if (!mountedRef.current || controller.signal.aborted) return;

                setZkStatus('Fetching file for browser encryption...');
                const dlResp = await api.get<ArrayBuffer>(
                    `/files/${encodeURIComponent(file.id)}/download`,
                    { responseType: 'arraybuffer', signal: controller.signal }
                );
                if (!mountedRef.current || controller.signal.aborted) return;

                const plainBytes = new Uint8Array(dlResp.data);
                const objectKey = `users/${activeUser.id}/zk/${generateObjectUuid()}.enc`;

                setZkStatus('Re-encrypting in browser via WebAssembly...');
                let encResult;
                try {
                    encResult = await wasmCrypto.encryptZKFile(plainBytes, objectKey, {
                        transferInput: true,
                    });
                } finally {
                    try {
                        plainBytes.fill(0);
                    } catch {
                        // Buffer may be detached after Worker transfer
                    }
                }
                if (!mountedRef.current || controller.signal.aborted) {
                    encResult.ciphertext.fill(0);
                    return;
                }

                setZkStatus('Uploading encrypted ciphertext...');
                const encryptedBlob = new Blob([encResult.ciphertext], {
                    type: 'application/octet-stream',
                });
                encResult.ciphertext.fill(0);

                const response = await shareService.createZKShare(
                    encryptedBlob,
                    {
                        object_key: objectKey,
                        original_name: file.original_name,
                        mime_type: file.mime_type || 'application/octet-stream',
                        size: file.size,
                        ...(trimmedPassword ? { password: trimmedPassword } : {}),
                        ...(expiresAt ? { expires_at: expiresAt } : {}),
                        ...(chosenExpiry?.hours ? { expires_in_hours: chosenExpiry.hours } : {}),
                        ...(limit ? { download_limit: limit } : {}),
                        allow_preview: burnAfterRead ? false : allowPreview,
                        burn_after_read: burnAfterRead,
                        ...(trimmedNote ? { sender_note: trimmedNote } : {}),
                    },
                    controller.signal
                );
                if (!mountedRef.current || controller.signal.aborted) return;

                const url = `${window.location.origin}/share/${response.token}#key=${encodeURIComponent(encResult.keyB64)}`;
                setHadPassword(Boolean(trimmedPassword));
                setPassword('');
                setShowPassword(false);
                setCreatedShare(response);
                setShareUrl(url);
                onCreated?.(response);
                addToast('Zero-Knowledge share link created', 'success');
                return;
            }

            const payload = {
                ...(trimmedPassword ? { password: trimmedPassword } : {}),
                ...(limit ? { limit } : {}),
                ...(expiresAt ? { expires_at: expiresAt } : {}),
                allow_preview: burnAfterRead ? false : allowPreview,
                burn_after_read: burnAfterRead,
                ...(trimmedNote ? { sender_note: trimmedNote } : {}),
            };

            const response = isFolder
                ? await shareService.createFolderShare({ path: folderPath!, ...payload })
                : await shareService.createShare(file!.id, payload);
            if (!mountedRef.current || controller.signal.aborted) return;

            const url = `${window.location.origin}/share/${response.token}`;
            setHadPassword(Boolean(trimmedPassword));
            setPassword('');
            setShowPassword(false);
            setCreatedShare(response);
            setShareUrl(url);
            onCreated?.(response);
            addToast('Share link created', 'success');
        } catch (error: unknown) {
            if (!mountedRef.current || controller.signal.aborted || fileService.isAbortError(error)) {
                return;
            }
            console.error('Failed to create share:', error);
            const msg =
                (error as { response?: { data?: { error?: string } }; message?: string })?.response?.data
                    ?.error ||
                (error as { message?: string })?.message ||
                'Failed to create share link';
            addToast(msg, 'error');
        } finally {
            if (abortControllerRef.current === controller) {
                abortControllerRef.current = null;
            }
            if (mountedRef.current) {
                setLoading(false);
                setZkStatus(null);
            }
        }
    };

    const copyToClipboard = async () => {
        if (!shareUrl) return;
        const ok = await copyTextToClipboard(shareUrl);
        if (ok) {
            setCopied(true);
            addToast('Link copied to clipboard', 'success');
            setTimeout(() => {
                if (mountedRef.current) setCopied(false);
            }, 2000);
        } else {
            addToast('Failed to copy link', 'error');
        }
    };

    const isBurnResult = !!(createdShare?.burn_after_read ?? burnAfterRead);
    const isZkResult = !!(createdShare?.is_zk ?? activeZkEnabled);
    const insecureWasmContext =
        wasmCrypto.isInsecureContext?.() ??
        (typeof window !== 'undefined' && window.isSecureContext === false);
    const submitDisabled = loading || (isStandaloneLocalZK && !localFile);

    return (
        <div
            className={styles.overlay}
            role="presentation"
            onClick={() => {
                if (!loading) onClose();
            }}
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
                        <span className={styles.typeBadge}>
                            {isStandaloneLocalZK ? 'Zero-Knowledge' : isFolder ? 'Folder' : 'File'}
                        </span>
                        <h2 id={titleId} title={isStandaloneLocalZK ? 'New ZK Share (Local File)' : targetTitle}>
                            {isStandaloneLocalZK
                                ? 'New ZK Share (Local File)'
                                : `Share “${targetTitle}”`}
                        </h2>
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

                {!shareUrl ? (
                    <>
                        <div className={styles.content}>
                            {canUseServerZK && !isStandaloneLocalZK && (
                                <label className={`${styles.toggleRow} ${zeroKnowledge ? styles.zkRowActive : ''}`}>
                                    <div className={styles.toggleInfo}>
                                        <span className={styles.toggleTitle}>
                                            Zero-Knowledge Link (<code className={styles.inlineCode}>#key=</code>)
                                        </span>
                                        <span className={styles.toggleDesc}>
                                            Encrypts in your browser with the key kept in the URL <code className={styles.inlineCode}>#fragment</code>. Protects against leaked storage/S3/DB dumps and passive server access; defending against a root-compromised server requires the offline <code className={styles.inlineCode}>0x40</code> CLI.
                                        </span>
                                    </div>
                                    <input
                                        type="checkbox"
                                        checked={zeroKnowledge}
                                        onChange={(e) => {
                                            setZeroKnowledge(e.target.checked);
                                            if (!e.target.checked) {
                                                setLocalFile(null);
                                                setLocalFileError(null);
                                            }
                                        }}
                                        disabled={loading}
                                        className={styles.toggleInput}
                                    />
                                    <span className={`${styles.toggleTrack} ${styles.zkTrack}`} />
                                </label>
                            )}

                            {activeZkEnabled && (
                                <>
                                    {!isStandaloneLocalZK && !localFile && (
                                        <div className={styles.zkInfoNote} role="note">
                                            Re-encrypts an existing server-stored file for link-only access; for true zero-server-plaintext sharing, pick a local file below.
                                        </div>
                                    )}

                                    <div className={styles.localFileBox}>
                                        <div className={styles.localFileHeader}>
                                            <span className={styles.localFileTitle}>
                                                {isStandaloneLocalZK
                                                    ? 'Local File to Encrypt (<= 100 MiB)'
                                                    : 'Direct Local File (<= 100 MiB, optional)'}
                                            </span>
                                            <div className={styles.localFileActions}>
                                                <button
                                                    type="button"
                                                    className={styles.localFileBtn}
                                                    onClick={() => localFileInputRef.current?.click()}
                                                    disabled={loading}
                                                >
                                                    {localFile ? 'Change local file' : 'Pick local file'}
                                                </button>
                                                {localFile && (
                                                    <button
                                                        type="button"
                                                        className={styles.localFileClearBtn}
                                                        onClick={() => {
                                                            setLocalFile(null);
                                                            setLocalFileError(null);
                                                        }}
                                                        disabled={loading}
                                                    >
                                                        {isStandaloneLocalZK ? 'Clear' : 'Use server file'}
                                                    </button>
                                                )}
                                            </div>
                                            <input
                                                ref={localFileInputRef}
                                                type="file"
                                                className={styles.hiddenFileInput}
                                                tabIndex={-1}
                                                aria-hidden="true"
                                                disabled={loading}
                                                onChange={handleLocalFileChange}
                                            />
                                        </div>

                                        {localFile ? (
                                            <div className={styles.localFileSelected}>
                                                <span className={styles.localFileName} title={localFile.name}>
                                                    {localFile.name}
                                                </span>
                                                <span className={styles.localFileSize}>
                                                    {fileService.formatFileSize(localFile.size)}
                                                </span>
                                            </div>
                                        ) : null}

                                        <p className={styles.localFileHint}>
                                            {isStandaloneLocalZK || localFile
                                                ? 'Encrypts directly in browser WebAssembly before upload so only ciphertext is sent to the server. Protects against leaked storage/S3/DB dumps and passive server access; defending against a root-compromised server requires the offline 0x40 CLI.'
                                                : 'Choose a fresh file from disk to encrypt in your browser before upload so the server only stores ciphertext.'}
                                        </p>
                                    </div>

                                    {localFileError && (
                                        <div className={styles.localFileError} role="alert">
                                            {localFileError}
                                        </div>
                                    )}
                                </>
                            )}

                            {canUseZK && activeZkEnabled && insecureWasmContext && (
                                <div className={styles.insecureContextBanner} role="alert">
                                    <strong>Insecure HTTP connection detected:</strong> Browser{' '}
                                    <code>SubtleCrypto</code> is disabled in non-HTTPS contexts, so SHA-384
                                    integrity verification (SRI) of the WebAssembly encryption module cannot be
                                    enforced. Switch to HTTPS before creating Zero-Knowledge links.
                                </div>
                            )}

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
                                        disabled={loading}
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
                                <div className={styles.presetsRow} role="group" aria-labelledby={expiryLabelId}>
                                    {EXPIRY_OPTIONS.map((opt) => (
                                        <button
                                            key={opt.key}
                                            type="button"
                                            className={`${styles.presetBtn} ${expiryPreset === opt.key ? styles.presetActive : ''}`}
                                            onClick={() => setExpiryPreset(opt.key)}
                                            disabled={loading}
                                            aria-pressed={expiryPreset === opt.key}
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
                                    disabled={loading}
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
                                    disabled={burnAfterRead || loading}
                                />
                            </div>

                            {!activeZkEnabled && (
                                <label className={`${styles.toggleRow} ${burnAfterRead ? styles.toggleDisabled : ''}`}>
                                    <div className={styles.toggleInfo}>
                                        <span className={styles.toggleTitle}>Allow Online Preview</span>
                                        <span className={styles.toggleDesc}>Visitors can view media and documents before downloading</span>
                                    </div>
                                    <input
                                        type="checkbox"
                                        checked={allowPreview}
                                        onChange={(e) => setAllowPreview(e.target.checked)}
                                        disabled={burnAfterRead || loading}
                                        className={styles.toggleInput}
                                    />
                                    <span className={styles.toggleTrack} />
                                </label>
                            )}

                            <div className={styles.field}>
                                <div className={styles.labelRow}>
                                    <label htmlFor="share-sender-note">Note for recipient (optional)</label>
                                    <span className={styles.charCount}>{senderNote.length}/500</span>
                                </div>
                                <textarea
                                    id="share-sender-note"
                                    rows={2}
                                    maxLength={500}
                                    placeholder="Add a short message or context for the recipient…"
                                    value={senderNote}
                                    onChange={(e) => setSenderNote(e.target.value)}
                                    disabled={loading}
                                />
                            </div>

                            {zkStatus && (
                                <div className={styles.zkStatusBar} role="status" aria-live="polite">
                                    <span className={styles.zkDot} aria-hidden="true" />
                                    <span>{zkStatus}</span>
                                </div>
                            )}
                        </div>

                        <div className={styles.actions}>
                            <button type="button" className={styles.cancelButton} onClick={onClose} disabled={loading}>
                                Cancel
                            </button>
                            <button
                                type="button"
                                className={styles.submitButton}
                                onClick={handleSubmit}
                                disabled={submitDisabled}
                            >
                                {loading
                                    ? activeZkEnabled
                                        ? 'Encrypting...'
                                        : 'Creating...'
                                    : activeZkEnabled
                                      ? 'Encrypt & Create Link'
                                      : 'Create Link'}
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
                                    title={`QR code for share link to ${targetTitle}`}
                                />
                            </div>
                            <span className={styles.qrHint}>Scan QR code to open link</span>
                        </div>

                        <div className={styles.metaPills}>
                            {isZkResult && (
                                <span className={`${styles.pill} ${styles.zkPill}`}>Zero-Knowledge (#key=)</span>
                            )}
                            {isBurnResult && (
                                <span className={`${styles.pill} ${styles.burnPill}`}>Burn after read</span>
                            )}
                            {(createdShare?.has_password || hadPassword) && (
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
                            {!isZkResult && (
                                <span className={styles.pill}>
                                    {allowPreview && !isBurnResult ? 'Preview on' : 'Download only'}
                                </span>
                            )}
                        </div>

                        {isZkResult && (
                            <p className={styles.zkNotice}>
                                Save the full URL including <code>#key=</code>. The decryption key stays in the URL fragment and is not stored on the server (protects against leaked storage/S3/DB dumps and passive server access).
                            </p>
                        )}

                        <div className={styles.linkGroup}>
                            <input
                                readOnly
                                aria-label="Share link URL"
                                value={shareUrl}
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

