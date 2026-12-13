import { useEffect, useRef, useState } from 'react';
import { useParams } from 'react-router-dom';
import { dropboxService } from '../../services/dropboxService';
import type { PublicDropBoxInfo } from '../../services/dropboxService';
import { fileService } from '../../services/fileService';
import Logo from '../../elements/Logo/Logo';
import FullPageLoader from '../../elements/FullPageLoader/FullPageLoader';
import { useTheme } from '../../contexts/ThemeContext';
import styles from './dropBoxPage.module.scss';

interface QueueItem {
    id: string;
    name: string;
    size: number;
    percent: number;
    status: 'queued' | 'uploading' | 'done' | 'error';
    error?: string;
}

export default function DropBoxPage() {
    const { token } = useParams<{ token: string }>();
    const { theme, toggleTheme } = useTheme();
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

    useEffect(() => {
        if (token) {
            loadDropBox(token);
        }
    }, [token]);

    const loadDropBox = async (dropToken: string, silent = false) => {
        try {
            if (!silent) setLoading(true);
            setError(null);
            const data = await dropboxService.getPublicDropBox(dropToken);
            setDropBox(data);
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

    const enqueueAndUpload = async (fileList: FileList | File[]) => {
        if (!token || !dropBox || dropBox.locked) return;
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

        setQueue((prev) => [...batch.map((b) => b.item), ...prev]);
        setIsUploading(true);

        let localRemaining = dropBox.remaining_bytes;
        let localUploadCount = dropBox.upload_count;
        const maxFileBytes = dropBox.max_file_size;
        const maxFilesLimit = dropBox.max_files;

        for (const { item, file } of batch) {
            // Quick client-side pre-checks for instant feedback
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

            if (maxFilesLimit > 0 && localUploadCount >= maxFilesLimit) {
                setQueue((prev) =>
                    prev.map((q) =>
                        q.id === item.id
                            ? { ...q, status: 'error', error: 'File upload limit reached for this Drop-Box' }
                            : q
                    )
                );
                continue;
            }

            if (dropBox.max_total_size > 0 && file.size > localRemaining) {
                setQueue((prev) =>
                    prev.map((q) =>
                        q.id === item.id
                            ? {
                                  ...q,
                                  status: 'error',
                                  error: `Exceeds remaining quota (${fileService.formatFileSize(localRemaining)})`,
                              }
                            : q
                    )
                );
                continue;
            }

            setQueue((prev) =>
                prev.map((q) => (q.id === item.id ? { ...q, status: 'uploading', percent: 0 } : q))
            );

            try {
                const receipt = await dropboxService.uploadToDropBox(
                    token,
                    file,
                    (percent) => {
                        setQueue((prev) =>
                            prev.map((q) => (q.id === item.id ? { ...q, percent } : q))
                        );
                    },
                    senderName
                );

                const uploadedSize = receipt.size ?? file.size;
                localRemaining = Math.max(0, localRemaining - uploadedSize);
                localUploadCount += 1;

                setQueue((prev) =>
                    prev.map((q) =>
                        q.id === item.id
                            ? { ...q, name: receipt.original_name || q.name, status: 'done', percent: 100 }
                            : q
                    )
                );

                setDropBox((prev) =>
                    prev
                        ? {
                              ...prev,
                              remaining_bytes: Math.max(0, prev.remaining_bytes - uploadedSize),
                              upload_count: prev.upload_count + 1,
                          }
                        : prev
                );
            } catch (err: unknown) {
                const msg =
                    (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                    'Upload failed';
                setQueue((prev) =>
                    prev.map((q) =>
                        q.id === item.id ? { ...q, status: 'error', error: msg } : q
                    )
                );
            }
        }

        setIsUploading(false);
        if (fileInputRef.current) {
            fileInputRef.current.value = '';
        }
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
        ((dropBox.max_files > 0 && dropBox.upload_count >= dropBox.max_files) ||
            (dropBox.max_total_size > 0 && dropBox.remaining_bytes <= 0));

    return (
        <div className={styles.container}>
            <header className={styles.header}>
                <div className={styles.brand}>
                    <Logo width={36} height={36} />
                    <span>0x40 Cloud</span>
                </div>
                <button
                    type="button"
                    className={styles.themeBtn}
                    onClick={toggleTheme}
                    title={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
                >
                    {theme === 'dark' ? (
                        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                            <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
                        </svg>
                    ) : (
                        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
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
                            <h3>Unavailable</h3>
                            <p>{error}</p>
                        </div>
                    </div>
                ) : !dropBox ? (
                    <div className={styles.card}>
                        <div className={styles.errorBox}>
                            <p>Drop-Box not found</p>
                        </div>
                    </div>
                ) : dropBox.locked ? (
                    <div className={styles.card}>
                        <div className={styles.iconWrapper}>
                            <svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                            </svg>
                        </div>
                        <div className={styles.titleBlock}>
                            <span className={styles.badge}>Protected Drop-Box</span>
                            <h1>{dropBox.title || 'Password Required'}</h1>
                            {dropBox.description ? (
                                <p>{dropBox.description}</p>
                            ) : (
                                <p>Enter the password to upload files to this encrypted Drop-Box.</p>
                            )}
                        </div>

                        {dropBox.is_pq_encrypted && (
                            <div className={styles.pqPill}>
                                Offline PQ Key · X25519 + ML-KEM-768
                                {dropBox.pq_fingerprint ? ` · fp: ${dropBox.pq_fingerprint}` : ''}
                            </div>
                        )}

                        {unlockError && <div className={styles.inlineError}>{unlockError}</div>}

                        <form className={styles.unlockForm} onSubmit={handleUnlock}>
                            <input
                                type="password"
                                placeholder="Enter password"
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
                            {dropBox.is_pq_encrypted
                                ? 'Encrypted on upload · 0X40V2 AES-256-GCM · Offline PQ Key'
                                : 'Encrypted on upload · 0X40V2 AES-256-GCM'}
                        </footer>
                    </div>
                ) : (
                    <div className={styles.uploadCard}>
                        <div className={styles.uploadHeader}>
                            <div className={styles.badgeRow}>
                                <span className={styles.badge}>Write-Only Drop-Box</span>
                                {dropBox.is_pq_encrypted && (
                                    <span
                                        className={styles.pqPill}
                                        title="Encrypted with recipient's offline X25519 + ML-KEM-768 public key"
                                    >
                                        Offline PQ Key · X25519 + ML-KEM-768
                                        {dropBox.pq_fingerprint ? ` · fp: ${dropBox.pq_fingerprint}` : ''}
                                    </span>
                                )}
                            </div>
                            <h1>{dropBox.title}</h1>
                            {dropBox.description && (
                                <p className={styles.description}>{dropBox.description}</p>
                            )}
                        </div>

                        <div className={styles.quotaRow}>
                            <span className={styles.quotaPill}>
                                Max file: {fileService.formatFileSize(dropBox.max_file_size)}
                            </span>
                            <span className={styles.quotaPill}>
                                Remaining: {fileService.formatFileSize(Math.max(0, dropBox.remaining_bytes))}
                            </span>
                            {dropBox.max_files > 0 && (
                                <span className={styles.quotaPill}>
                                    Files: {dropBox.upload_count} / {dropBox.max_files}
                                </span>
                            )}
                            {dropBox.expires_at && (
                                <span className={styles.quotaPill}>
                                    Expires {new Date(dropBox.expires_at).toLocaleDateString()}
                                </span>
                            )}
                        </div>

                        <div className={styles.senderField}>
                            <label htmlFor="dropbox-sender">Your name (optional)</label>
                            <input
                                id="dropbox-sender"
                                type="text"
                                maxLength={64}
                                placeholder="Optional — helps identify your files"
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
                                <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                                    <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                                    <polyline points="17 8 12 3 7 8" />
                                    <line x1="12" y1="3" x2="12" y2="15" />
                                </svg>
                            </div>
                            {quotaExhausted ? (
                                <>
                                    <span className={styles.dropZoneTitle}>Upload limit reached</span>
                                    <span className={styles.dropZoneSub}>
                                        This Drop-Box has reached its quota and cannot accept additional files.
                                    </span>
                                </>
                            ) : (
                                <>
                                    <span className={styles.dropZoneTitle}>
                                        {isDragging ? 'Drop files to upload' : 'Drop files here or click to select'}
                                    </span>
                                    <span className={styles.dropZoneSub}>
                                        {dropBox.is_pq_encrypted
                                            ? 'Files are sealed with the recipient’s offline PQ public key. Neither the server nor uploaders can decrypt them.'
                                            : 'Files are encrypted immediately. You will not see other uploaded files.'}
                                    </span>
                                </>
                            )}
                        </div>

                        {queue.length > 0 && (
                            <div className={styles.queueSection}>
                                <div className={styles.queueHeader}>
                                    <span>Uploads ({queue.filter((q) => q.status === 'done').length}/{queue.length})</span>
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
                                                            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                                                                <polyline points="20 6 9 17 4 12" />
                                                            </svg>
                                                            Uploaded
                                                        </span>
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
                                                <span>{fileService.formatFileSize(item.size)}</span>
                                                {item.error && <span className={styles.queueErrorText}>{item.error}</span>}
                                            </div>
                                            {(item.status === 'uploading' || item.status === 'done') && (
                                                <div className={styles.progressTrack}>
                                                    <div
                                                        className={`${styles.progressFill} ${item.status === 'done' ? styles.progressDone : ''}`}
                                                        style={{ width: `${item.percent}%` }}
                                                    />
                                                </div>
                                            )}
                                        </div>
                                    ))}
                                </div>
                            </div>
                        )}

                        <footer className={styles.techFooter}>
                            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                            </svg>
                            <span>
                                {dropBox.is_pq_encrypted
                                    ? `Offline PQ Key · X25519 + ML-KEM-768${dropBox.pq_fingerprint ? ` · fp: ${dropBox.pq_fingerprint}` : ''}`
                                    : 'Encrypted on upload · 0X40V2 AES-256-GCM'}
                            </span>
                        </footer>
                    </div>
                )}
            </main>
        </div>
    );
}
