import { useEffect, useRef, useState } from 'react';
import { useParams } from 'react-router-dom';
import { dropboxService } from '../../services/dropboxService';
import type { DropBoxUploadReceipt, PublicDropBoxInfo } from '../../services/dropboxService';
import { adminService } from '../../services/adminService';
import { fileService } from '../../services/fileService';
import { wasmCrypto } from '../../utils/wasmCrypto';
import Logo from '../../elements/Logo/Logo';
import FullPageLoader from '../../elements/FullPageLoader/FullPageLoader';
import { useTheme } from '../../contexts/useTheme';
import styles from './dropBoxPage.module.scss';

const MAX_CLIENT_WASM_BYTES = 100 * 1024 * 1024; // 100 MiB browser RAM cap

interface QueueItem {
    id: string;
    name: string;
    size: number;
    percent: number;
    status: 'queued' | 'encrypting' | 'uploading' | 'done' | 'error';
    statusNote?: string;
    error?: string;
    receipt?: DropBoxUploadReceipt;
}

function sanitizeReceiptFilenamePart(filename: string): string {
    const cleaned = filename.replace(/[^a-zA-Z0-9._-]+/g, '_').replace(/^_+|_+$/g, '');
    return (cleaned || 'file').slice(0, 80);
}

function buildDeliveryReceiptText(
    instanceName: string,
    dropBoxTitle: string,
    receipt: DropBoxUploadReceipt
): string {
    const receivedUtc = new Date(receipt.received_at || receipt.created_at).toISOString();
    const kemSuite = receipt.is_pq_encrypted
        ? 'Hybrid Post-Quantum E2EE (X25519 + ML-KEM-768)'
        : 'Standard Server-Side Encryption (0X40V2 AES-256-GCM)';

    const lines = [
        '========================================================================',
        `${instanceName.toUpperCase()} — CRYPTOGRAPHIC DELIVERY RECEIPT`,
        '========================================================================',
        `Receipt ID          : ${receipt.receipt_id || receipt.id}`,
        `File ID             : ${receipt.id}`,
        `Received At (UTC)   : ${receivedUtc}`,
        `Drop-Box            : ${dropBoxTitle}`,
        `Filename            : ${receipt.original_name}`,
        `Size                : ${receipt.size} bytes (${fileService.formatFileSize(receipt.size)})`,
        `MIME Type           : ${receipt.mime_type || 'application/octet-stream'}`,
        `SHA-256             : ${receipt.sha256 || 'N/A'}`,
        `Encryption Suite    : ${kemSuite}`,
    ];
    if (receipt.pq_fingerprint) {
        lines.push(`PQ Key Fingerprint  : ${receipt.pq_fingerprint}`);
    }
    lines.push(`HMAC-SHA256 Sig     : ${receipt.receipt_signature || 'N/A'}`);
    lines.push('========================================================================');
    lines.push('Retain this file as verifiable proof of encrypted file delivery.');
    lines.push('');
    return lines.join('\n');
}

export default function DropBoxPage() {
    const { token } = useParams<{ token: string }>();
    const { theme, toggleTheme } = useTheme();
    const [brandName, setBrandName] = useState('0x40 Cloud');
    const [dropBox, setDropBox] = useState<PublicDropBoxInfo | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);

    const [password, setPassword] = useState('');
    const [unlocking, setUnlocking] = useState(false);
    const [unlockError, setUnlockError] = useState<string | null>(null);

    const [senderName, setSenderName] = useState('');
    const [isDragging, setIsDragging] = useState(false);
    const [queue, setQueue] = useState<QueueItem[]>([]);
    const [isUploading, setIsUploading] = useState(false);

    const fileInputRef = useRef<HTMLInputElement>(null);
    const dragCounterRef = useRef(0);
    const pendingQueueRef = useRef<Array<{ item: QueueItem; file: File }>>([]);
    const uploadingRef = useRef(false);
    const dropBoxRef = useRef<PublicDropBoxInfo | null>(null);
    const senderNameRef = useRef(senderName);

    useEffect(() => {
        dropBoxRef.current = dropBox;
    }, [dropBox]);

    useEffect(() => {
        senderNameRef.current = senderName;
    }, [senderName]);

    useEffect(() => {
        adminService
            .getPublicBranding()
            .then((b) => {
                if (b?.instance_name?.trim()) {
                    setBrandName(b.instance_name.trim());
                }
            })
            .catch(() => {
                // Keep default branding if endpoint is unavailable
            });
    }, []);

    useEffect(() => {
        pendingQueueRef.current = [];
        if (token) {
            void loadDropBox(token);
        }
    }, [token]);

    const handleDownloadReceipt = (receipt: DropBoxUploadReceipt) => {
        const text = buildDeliveryReceiptText(brandName, dropBox?.title || 'Drop-Box', receipt);
        const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
        const url = window.URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = url;
        link.setAttribute(
            'download',
            `0x40-receipt-${sanitizeReceiptFilenamePart(receipt.original_name)}.txt`
        );
        link.style.display = 'none';
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(() => window.URL.revokeObjectURL(url), 5000);
    };

    const loadDropBox = async (dropToken: string, silent = false) => {
        try {
            if (!silent) setLoading(true);
            setError(null);
            const data = await dropboxService.getPublicDropBox(dropToken);
            dropBoxRef.current = data;
            setDropBox(data);
            if (data.instance_name?.trim()) {
                setBrandName(data.instance_name.trim());
            }
        } catch (err: unknown) {
            console.error('Failed to load drop-box:', err);
            const axiosErr = err as { response?: { status?: number; data?: { error?: string } } };
            const status = axiosErr?.response?.status;
            const backendMsg = axiosErr?.response?.data?.error;
            if (backendMsg) {
                setError(backendMsg);
            } else if (status === 410) {
                setError('This Drop-Box is no longer accepting uploads (paused, expired, or quota reached).');
            } else {
                setError('Drop-Box not found. Please check the link and try again.');
            }
        } finally {
            if (!silent) setLoading(false);
        }
    };

    const handleUnlock = async (e: React.FormEvent) => {
        e.preventDefault();
        if (!token || !password.trim()) return;
        try {
            setUnlocking(true);
            setUnlockError(null);
            await dropboxService.unlockDropBox(token, password);
            setPassword('');
            await loadDropBox(token);
        } catch (err: unknown) {
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Incorrect password';
            setUnlockError(msg);
        } finally {
            setUnlocking(false);
        }
    };

    const drainUploadQueue = async (dropToken: string) => {
        if (uploadingRef.current) return;
        uploadingRef.current = true;
        setIsUploading(true);

        try {
            while (pendingQueueRef.current.length > 0) {
                const nextEntry = pendingQueueRef.current.shift();
                if (!nextEntry) break;
                const { item, file } = nextEntry;

                const liveDropBox = dropBoxRef.current;
                if (!liveDropBox || liveDropBox.locked) {
                    setQueue((prev) =>
                        prev.map((q) =>
                            q.id === item.id
                                ? { ...q, status: 'error', error: 'Drop-Box is unavailable' }
                                : q
                        )
                    );
                    continue;
                }

                const liveRemaining = liveDropBox.remaining_bytes ?? 0;
                const liveUploadCount = liveDropBox.upload_count ?? 0;
                const maxFileBytes = liveDropBox.max_file_size ?? 0;
                const maxTotalBytes = liveDropBox.max_total_size ?? 0;
                const maxFilesLimit = liveDropBox.max_files ?? 0;
                const canClientPQ = Boolean(liveDropBox.is_pq_encrypted && liveDropBox.pq_public_key);

                // Live client-side pre-checks using latest quota state
                if (maxFileBytes > 0 && file.size > maxFileBytes) {
                    setQueue((prev) =>
                        prev.map((q) =>
                            q.id === item.id
                                ? {
                                      ...q,
                                      status: 'error',
                                      error: `Exceeds max file size (${fileService.formatFileSize(maxFileBytes)})`,
                                  }
                                : q
                        )
                    );
                    continue;
                }

                if (maxFilesLimit > 0 && liveUploadCount >= maxFilesLimit) {
                    setQueue((prev) =>
                        prev.map((q) =>
                            q.id === item.id
                                ? { ...q, status: 'error', error: 'File upload limit reached for this Drop-Box' }
                                : q
                        )
                    );
                    continue;
                }

                if (maxTotalBytes > 0 && file.size > liveRemaining) {
                    setQueue((prev) =>
                        prev.map((q) =>
                            q.id === item.id
                                ? {
                                      ...q,
                                      status: 'error',
                                      error: `Exceeds remaining quota (${fileService.formatFileSize(liveRemaining)})`,
                                  }
                                : q
                        )
                    );
                    continue;
                }

                try {
                    let receipt;
                    const activeSender = senderNameRef.current;

                    if (canClientPQ && file.size <= MAX_CLIENT_WASM_BYTES) {
                        setQueue((prev) =>
                            prev.map((q) =>
                                q.id === item.id
                                    ? { ...q, status: 'encrypting', percent: 0, statusNote: 'Encrypting in browser...' }
                                    : q
                            )
                        );

                        const initRes = await dropboxService.initPreEncryptedUpload(dropToken);
                        const plainBytes = new Uint8Array(await file.arrayBuffer());
                        const targetPubKey = initRes.pq_public_key || liveDropBox.pq_public_key!;
                        let encResult;
                        try {
                            encResult = await wasmCrypto.encryptPQFile(
                                plainBytes,
                                targetPubKey,
                                initRes.object_key
                            );
                        } finally {
                            plainBytes.fill(0);
                        }

                        const ctBuffer = new Uint8Array(encResult.ciphertext);
                        const encryptedBlob = new Blob([ctBuffer], { type: 'application/octet-stream' });
                        ctBuffer.fill(0);
                        encResult.ciphertext.fill(0);

                        setQueue((prev) =>
                            prev.map((q) =>
                                q.id === item.id
                                    ? { ...q, status: 'uploading', percent: 0, statusNote: 'Uploading ciphertext...' }
                                    : q
                            )
                        );

                        receipt = await dropboxService.uploadPreEncryptedToDropBox(
                            dropToken,
                            encryptedBlob,
                            {
                                uploadToken: initRes.upload_token,
                                originalFilename: file.name,
                                originalMime: file.type || 'application/octet-stream',
                                plaintextSha256: encResult.plaintextSha256,
                                plaintextSize: file.size,
                                senderName: activeSender,
                            },
                            (percent) => {
                                setQueue((prev) =>
                                    prev.map((q) => (q.id === item.id ? { ...q, percent } : q))
                                );
                            }
                        );
                    } else {
                        const fallbackNote =
                            canClientPQ && file.size > MAX_CLIENT_WASM_BYTES
                                ? 'File exceeds 100 MiB browser limit — using server-side PQ encapsulation'
                                : undefined;

                        setQueue((prev) =>
                            prev.map((q) =>
                                q.id === item.id
                                    ? { ...q, status: 'uploading', percent: 0, statusNote: fallbackNote }
                                    : q
                            )
                        );

                        receipt = await dropboxService.uploadToDropBox(
                            dropToken,
                            file,
                            (percent) => {
                                setQueue((prev) =>
                                    prev.map((q) => (q.id === item.id ? { ...q, percent } : q))
                                );
                            },
                            activeSender
                        );
                    }

                    const uploadedSize = receipt.size ?? file.size;
                    if (dropBoxRef.current) {
                        dropBoxRef.current = {
                            ...dropBoxRef.current,
                            remaining_bytes: Math.max(0, (dropBoxRef.current.remaining_bytes ?? 0) - uploadedSize),
                            upload_count: (dropBoxRef.current.upload_count ?? 0) + 1,
                        };
                    }

                    const doneNote =
                        canClientPQ && file.size <= MAX_CLIENT_WASM_BYTES
                            ? 'Encrypted in browser · X25519 + ML-KEM-768'
                            : canClientPQ && file.size > MAX_CLIENT_WASM_BYTES
                              ? 'Sealed server-side with recipient PQ key (>100 MiB)'
                              : undefined;

                    setQueue((prev) =>
                        prev.map((q) =>
                            q.id === item.id
                                ? {
                                      ...q,
                                      name: receipt.original_name || q.name,
                                      status: 'done',
                                      percent: 100,
                                      statusNote: doneNote,
                                      receipt,
                                  }
                                : q
                        )
                    );

                    setDropBox((prev) =>
                        prev
                            ? {
                                  ...prev,
                                  remaining_bytes: Math.max(0, (prev.remaining_bytes ?? 0) - uploadedSize),
                                  upload_count: (prev.upload_count ?? 0) + 1,
                              }
                            : prev
                    );
                } catch (err: unknown) {
                    const msg =
                        (err as { response?: { data?: { error?: string } }; message?: string })?.response?.data
                            ?.error ||
                        (err as { message?: string })?.message ||
                        'Upload failed';
                    setQueue((prev) =>
                        prev.map((q) =>
                            q.id === item.id ? { ...q, status: 'error', statusNote: undefined, error: msg } : q
                        )
                    );
                }
            }
        } finally {
            uploadingRef.current = false;
            setIsUploading(false);
        }
    };

    const enqueueAndUpload = (fileList: FileList | File[]) => {
        const liveDropBox = dropBoxRef.current;
        if (!token || !liveDropBox || liveDropBox.locked) return;
        const incoming = Array.from(fileList);
        if (incoming.length === 0) return;

        const batch: Array<{ item: QueueItem; file: File }> = incoming.map((file, idx) => ({
            item: {
                id: `${Date.now()}-${idx}-${Math.random().toString(36).slice(2, 7)}`,
                name: file.name,
                size: file.size,
                percent: 0,
                status: 'queued',
            },
            file,
        }));

        pendingQueueRef.current.push(...batch);
        setQueue((prev) => [...batch.map((b) => b.item), ...prev]);

        if (fileInputRef.current) {
            fileInputRef.current.value = '';
        }

        void drainUploadQueue(token);
    };

    const handleDragEnter = (e: React.DragEvent) => {
        e.preventDefault();
        e.stopPropagation();
        dragCounterRef.current += 1;
        setIsDragging(true);
    };

    const handleDragLeave = (e: React.DragEvent) => {
        e.preventDefault();
        e.stopPropagation();
        dragCounterRef.current -= 1;
        if (dragCounterRef.current <= 0) {
            dragCounterRef.current = 0;
            setIsDragging(false);
        }
    };

    const handleDragOver = (e: React.DragEvent) => {
        e.preventDefault();
        e.stopPropagation();
    };

    const handleDrop = (e: React.DragEvent) => {
        e.preventDefault();
        e.stopPropagation();
        dragCounterRef.current = 0;
        setIsDragging(false);
        if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
            void enqueueAndUpload(e.dataTransfer.files);
        }
    };

    if (loading) {
        return <FullPageLoader />;
    }

    const quotaExhausted =
        !!dropBox &&
        !dropBox.locked &&
        (((dropBox.max_files ?? 0) > 0 && (dropBox.upload_count ?? 0) >= (dropBox.max_files ?? 0)) ||
            ((dropBox.max_total_size ?? 0) > 0 && (dropBox.remaining_bytes ?? 0) <= 0));

    const isClientSidePQ = Boolean(!dropBox?.locked && dropBox?.is_pq_encrypted && dropBox?.pq_public_key);

    const metaItems: string[] = [];
    if (dropBox && !dropBox.locked) {
        if (typeof dropBox.max_file_size === 'number') {
            metaItems.push(`Max ${fileService.formatFileSize(dropBox.max_file_size)}`);
        }
        if (typeof dropBox.remaining_bytes === 'number') {
            metaItems.push(`${fileService.formatFileSize(Math.max(0, dropBox.remaining_bytes))} remaining`);
        }
        if ((dropBox.max_files ?? 0) > 0) {
            metaItems.push(`${dropBox.upload_count ?? 0}/${dropBox.max_files} files`);
        }
        if (dropBox.expires_at) {
            metaItems.push(`Expires ${new Date(dropBox.expires_at).toLocaleDateString()}`);
        }
    }

    const techFooterText = dropBox?.locked
        ? '0X40V2 · Encrypted File Request'
        : isClientSidePQ
          ? `WASM E2EE · X25519 + ML-KEM-768${dropBox?.pq_fingerprint ? ` · fp ${dropBox.pq_fingerprint}` : ''}`
          : dropBox?.is_pq_encrypted
            ? `X25519 + ML-KEM-768${dropBox.pq_fingerprint ? ` · fp ${dropBox.pq_fingerprint}` : ''}`
            : '0X40V2 · AES-256-GCM';

    return (
        <div className={styles.container}>
            <header className={styles.header}>
                <div className={styles.brand}>
                    <Logo width={24} height={24} />
                    <span>{brandName}</span>
                </div>
                <button
                    type="button"
                    className={styles.themeBtn}
                    onClick={toggleTheme}
                    title={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
                    aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
                >
                    {theme === 'dark' ? (
                        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                            <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
                        </svg>
                    ) : (
                        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                            <circle cx="12" cy="12" r="5" />
                            <line x1="12" y1="1" x2="12" y2="3" />
                            <line x1="12" y1="21" x2="12" y2="23" />
                            <line x1="4.22" y1="4.22" x2="5.64" y2="5.64" />
                            <line x1="18.36" y1="18.36" x2="19.78" y2="19.78" />
                            <line x1="1" y1="12" x2="3" y2="12" />
                            <line x1="21" y1="12" x2="23" y2="12" />
                            <line x1="4.22" y1="19.78" x2="5.64" y2="18.36" />
                            <line x1="18.36" y1="5.64" x2="19.78" y2="4.22" />
                        </svg>
                    )}
                </button>
            </header>

            <main className={styles.content}>
                {error ? (
                    <div className={styles.card}>
                        <div className={styles.errorBox}>
                            <span className={styles.eyebrow}>File Request</span>
                            <h3>Unavailable</h3>
                            <p>{error}</p>
                        </div>
                    </div>
                ) : !dropBox ? (
                    <div className={styles.card}>
                        <div className={styles.errorBox}>
                            <span className={styles.eyebrow}>File Request</span>
                            <h3>Not found</h3>
                            <p>Drop-Box not found</p>
                        </div>
                    </div>
                ) : dropBox.locked ? (
                    <div className={styles.card}>
                        <div className={styles.lockedHeader}>
                            <div className={styles.lockIconBox}>
                                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                                    <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                                    <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                                </svg>
                            </div>
                            <div className={styles.titleBlock}>
                                <span className={styles.eyebrow}>File Request</span>
                                <h1>{dropBox.title || 'Password Required'}</h1>
                                {dropBox.description ? (
                                    <p>{dropBox.description}</p>
                                ) : (
                                    <p>Enter the password to upload files to this encrypted file request.</p>
                                )}
                            </div>
                        </div>

                        {unlockError && <div className={styles.inlineError}>{unlockError}</div>}

                        <form className={styles.unlockForm} onSubmit={handleUnlock}>
                            <input
                                id="dropbox-unlock-password"
                                type="password"
                                placeholder="Enter password"
                                aria-label="Drop-Box password"
                                autoComplete="current-password"
                                value={password}
                                onChange={(e) => setPassword(e.target.value)}
                                autoFocus
                                required
                            />
                            <button type="submit" className={styles.primaryBtn} disabled={unlocking}>
                                {unlocking ? 'Unlocking...' : 'Unlock Drop-Box'}
                            </button>
                        </form>

                        <footer className={styles.techFooter}>
                            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                            </svg>
                            <span>{techFooterText}</span>
                        </footer>
                    </div>
                ) : (
                    <div className={styles.card}>
                        <div className={styles.uploadHeader}>
                            <span className={styles.eyebrow}>File Request</span>
                            <h1>{dropBox.title || 'Drop-Box'}</h1>
                            {dropBox.description && (
                                <p className={styles.description}>{dropBox.description}</p>
                            )}
                            <div className={styles.metaStrip}>
                                {metaItems.map((entry, idx) => (
                                    <span key={entry} className={styles.metaItem}>
                                        {idx > 0 && <span className={styles.metaSep} aria-hidden="true">·</span>}
                                        {entry}
                                    </span>
                                ))}
                            </div>
                        </div>

                        {isClientSidePQ && (
                            <div className={styles.pqWasmBanner}>
                                <div className={styles.pqWasmTitleRow}>
                                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                                    </svg>
                                    <span>Client-Side Post-Quantum E2EE · X25519 + ML-KEM-768</span>
                                </div>
                                <p className={styles.pqWasmSub}>
                                    Files are encrypted in your browser via WebAssembly before upload. Even the server never sees plaintext.
                                </p>
                            </div>
                        )}

                        <div className={styles.senderField}>
                            <label htmlFor="dropbox-sender">
                                Your name <span className={styles.optionalTag}>(optional)</span>
                            </label>
                            <input
                                id="dropbox-sender"
                                type="text"
                                maxLength={64}
                                placeholder="Helps identify your files"
                                value={senderName}
                                onChange={(e) => setSenderName(e.target.value)}
                                disabled={isUploading || quotaExhausted}
                            />
                        </div>

                        <div
                            className={`${styles.dropZone} ${isDragging ? styles.dropZoneDragging : ''} ${quotaExhausted ? styles.dropZoneDisabled : ''}`}
                            onDragEnter={!quotaExhausted ? handleDragEnter : undefined}
                            onDragOver={!quotaExhausted ? handleDragOver : undefined}
                            onDragLeave={!quotaExhausted ? handleDragLeave : undefined}
                            onDrop={!quotaExhausted ? handleDrop : undefined}
                            onClick={() => !quotaExhausted && fileInputRef.current?.click()}
                            role="button"
                            tabIndex={quotaExhausted ? -1 : 0}
                            onKeyDown={(e) => {
                                if (!quotaExhausted && (e.key === 'Enter' || e.key === ' ')) {
                                    e.preventDefault();
                                    fileInputRef.current?.click();
                                }
                            }}
                        >
                            <input
                                ref={fileInputRef}
                                type="file"
                                multiple
                                className={styles.hiddenInput}
                                disabled={quotaExhausted}
                                onChange={(e) => {
                                    if (e.target.files) {
                                        void enqueueAndUpload(e.target.files);
                                    }
                                }}
                            />
                            <div className={styles.dropZoneIcon}>
                                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
                                    <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                                    <polyline points="17 8 12 3 7 8" />
                                    <line x1="12" y1="3" x2="12" y2="15" />
                                </svg>
                            </div>
                            {quotaExhausted ? (
                                <>
                                    <span className={styles.dropZoneTitle}>Upload limit reached</span>
                                    <span className={styles.dropZoneSub}>
                                        This file request has reached its quota and cannot accept additional files.
                                    </span>
                                </>
                            ) : (
                                <>
                                    <span className={styles.dropZoneTitle}>
                                        {isDragging ? 'Drop files to upload' : 'Drop files here or click to browse'}
                                    </span>
                                    <span className={styles.dropZoneSub}>
                                        {isClientSidePQ
                                            ? 'Sealed locally in your browser to the recipient’s offline PQ key (files >100 MiB fall back to server-side PQ encapsulation).'
                                            : dropBox.is_pq_encrypted
                                              ? 'Sealed with the recipient’s offline PQ public key. Neither the server nor uploaders can decrypt them.'
                                              : 'Files are encrypted immediately. Other uploaded files remain private.'}
                                    </span>
                                </>
                            )}
                        </div>

                        {queue.length > 0 && (
                            <div className={styles.queueSection}>
                                <div className={styles.queueHeader}>
                                    <span>Uploads</span>
                                    <span className={styles.queueCount}>
                                        {queue.filter((q) => q.status === 'done').length}/{queue.length}
                                    </span>
                                </div>
                                <div className={styles.queueList}>
                                    {queue.map((item) => (
                                        <div key={item.id} className={styles.queueItem}>
                                            <div className={styles.queueItemTop}>
                                                <span className={styles.queueFileName} title={item.name}>
                                                    {item.name}
                                                </span>
                                                <span className={styles.queueStatus}>
                                                    {item.status === 'done' && (
                                                        <span className={styles.statusDone}>
                                                            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round">
                                                                <polyline points="20 6 9 17 4 12" />
                                                            </svg>
                                                            Uploaded
                                                        </span>
                                                    )}
                                                    {item.status === 'encrypting' && (
                                                        <span className={styles.statusEncrypting}>Encrypting…</span>
                                                    )}
                                                    {item.status === 'uploading' && (
                                                        <span className={styles.statusUploading}>{item.percent}%</span>
                                                    )}
                                                    {item.status === 'queued' && (
                                                        <span className={styles.statusQueued}>Queued</span>
                                                    )}
                                                    {item.status === 'error' && (
                                                        <span className={styles.statusError}>Failed</span>
                                                    )}
                                                </span>
                                            </div>
                                            <div className={styles.queueMetaRow}>
                                                <span className={styles.queueSize}>{fileService.formatFileSize(item.size)}</span>
                                                {item.error ? (
                                                    <span className={styles.queueErrorText}>{item.error}</span>
                                                ) : item.statusNote ? (
                                                    <span className={styles.queueNoteText}>{item.statusNote}</span>
                                                ) : null}
                                            </div>
                                            {(item.status === 'encrypting' || item.status === 'uploading' || item.status === 'done') && (
                                                <div className={styles.progressTrack}>
                                                    <div
                                                        className={`${styles.progressFill} ${item.status === 'done' ? styles.progressDone : item.status === 'encrypting' ? styles.progressEncrypting : ''}`}
                                                        style={{ width: item.status === 'encrypting' ? '35%' : `${item.percent}%` }}
                                                    />
                                                </div>
                                            )}
                                            {item.status === 'done' && item.receipt && (
                                                <div className={styles.receiptRow}>
                                                    <span
                                                        className={styles.receiptIdTag}
                                                        title={item.receipt.receipt_id || item.receipt.id}
                                                    >
                                                        Receipt {(item.receipt.receipt_id || item.receipt.id).slice(0, 18)}…
                                                    </span>
                                                    <button
                                                        type="button"
                                                        className={styles.receiptBtn}
                                                        onClick={() => handleDownloadReceipt(item.receipt!)}
                                                    >
                                                        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                                            <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
                                                            <polyline points="14 2 14 8 20 8" />
                                                            <line x1="12" y1="18" x2="12" y2="12" />
                                                            <polyline points="9 15 12 18 15 15" />
                                                        </svg>
                                                        <span>Download Receipt</span>
                                                    </button>
                                                </div>
                                            )}
                                        </div>
                                    ))}
                                </div>
                            </div>
                        )}

                        <footer className={styles.techFooter}>
                            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                            </svg>
                            <span>{techFooterText}</span>
                        </footer>
                    </div>
                )}
            </main>
        </div>
    );
}


