import { lazy, Suspense, useEffect, useMemo, useRef, useState } from 'react';
import { useParams } from 'react-router-dom';
import api from '../../api/axios';
import { shareService } from '../../services/shareService';
import type { PublicShareInfo, PublicFileMeta } from '../../services/shareService';
import { fileService } from '../../services/fileService';
import { wasmCrypto } from '../../utils/wasmCrypto';
import { useDialogA11y } from '../../hooks/useDialogA11y';
import {
    classifyDecryptedPreview,
    detectDecryptedPreviewKindHint,
    detectPreviewKind,
    type DecryptedPreviewKind,
} from '../../utils/previewSafety';
import Logo from '../../elements/Logo/Logo';
import styles from './download.module.scss';
import FullPageLoader from '../../elements/FullPageLoader/FullPageLoader';
import { useTheme } from '../../contexts/useTheme';

const FilePreview = lazy(() => import('../../elements/filePreview/filePreview'));

type FolderViewMode = 'gallery' | 'list';

interface ZKDecryptedPreview {
    blobUrl: string;
    kind: DecryptedPreviewKind;
    text?: string;
    sha256: string;
    filename: string;
    size: number;
}

const MAX_ZK_TEXT_PREVIEW_BYTES = 2 * 1024 * 1024;
const MAX_ZK_BROWSER_DECRYPT_BYTES = 100 * 1024 * 1024; // 100 MiB hard cap for in-browser WASM decryption
const PUBLIC_IMAGE_EXTS = new Set(['png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'bmp', 'svg']);
const PUBLIC_VIDEO_EXTS = new Set(['mp4', 'webm', 'mov', 'm4v', 'mkv', 'ogv']);

function extractKeyFromHash(): string {
    if (typeof window === 'undefined') return '';
    const rawHash = window.location.hash.replace(/^#/, '');
    if (!rawHash) return '';
    const params = new URLSearchParams(rawHash);
    const keyParam = params.get('key');
    if (keyParam) return keyParam.trim();
    if (rawHash.startsWith('key=')) {
        try {
            return decodeURIComponent(rawHash.slice(4)).trim();
        } catch {
            return rawHash.slice(4).trim();
        }
    }
    return '';
}

function getExt(filename: string): string {
    const clean = filename.toLowerCase();
    const dot = clean.lastIndexOf('.');
    return dot >= 0 ? clean.slice(dot + 1) : '';
}

function isPublicImage(file: PublicFileMeta): boolean {
    const mime = (file.mime_type || '').toLowerCase();
    if (mime.startsWith('image/')) return true;
    return Boolean(file.has_thumbnail) || PUBLIC_IMAGE_EXTS.has(getExt(file.original_name));
}

function isPublicVideo(file: PublicFileMeta): boolean {
    const mime = (file.mime_type || '').toLowerCase();
    if (mime.startsWith('video/')) return true;
    return PUBLIC_VIDEO_EXTS.has(getExt(file.original_name));
}

function isSvgFile(file: PublicFileMeta): boolean {
    return (file.mime_type || '').toLowerCase() === 'image/svg+xml' || getExt(file.original_name) === 'svg';
}

interface GalleryCardProps {
    token: string;
    file: PublicFileMeta;
    canPreview: boolean;
    onOpenMedia: () => void;
    onPreviewOther: () => void;
    onDownload: () => void;
}

function PublicGalleryCard({
    token,
    file,
    canPreview,
    onOpenMedia,
    onPreviewOther,
    onDownload,
}: GalleryCardProps) {
    const isImg = isPublicImage(file);
    const isVid = isPublicVideo(file);
    const isMedia = isImg || isVid;

    const initialStage: 'thumb' | 'preview' | 'fallback' =
        !isImg
            ? 'fallback'
            : isSvgFile(file)
              ? 'preview'
              : 'thumb';

    const [stage, setStage] = useState<'thumb' | 'preview' | 'fallback'>(initialStage);

    useEffect(() => {
        setStage(initialStage);
    }, [file.id, initialStage]);

    const imgSrc =
        stage === 'thumb'
            ? shareService.getPublicThumbnailUrl(token, file.id)
            : stage === 'preview'
              ? shareService.getPublicPreviewUrl(token, file.id)
              : null;

    const handleCardClick = () => {
        if (!canPreview) {
            onDownload();
            return;
        }
        if (isMedia) {
            onOpenMedia();
        } else if (detectPreviewKind(file.original_name, file.mime_type) !== 'none') {
            onPreviewOther();
        } else {
            onDownload();
        }
    };

    return (
        <div className={styles.galleryCard}>
            <button
                type="button"
                className={styles.galleryCardTrigger}
                onClick={handleCardClick}
                aria-label={canPreview ? `Preview ${file.original_name}` : `Download ${file.original_name}`}
            >
                <div className={styles.galleryThumbWrap}>
                    {imgSrc && canPreview ? (
                        <img
                            src={imgSrc}
                            alt={file.original_name}
                            loading="lazy"
                            className={styles.galleryThumbImg}
                            onError={() => {
                                if (stage === 'thumb') {
                                    setStage('preview');
                                } else {
                                    setStage('fallback');
                                }
                            }}
                        />
                    ) : isVid ? (
                        <div className={styles.galleryVideoStub}>
                            <div className={styles.galleryPlayCircle}>
                                <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor">
                                    <polygon points="7 4 20 12 7 20 7 4" />
                                </svg>
                            </div>
                            <span className={styles.galleryVideoTag}>VIDEO</span>
                        </div>
                    ) : (
                        <div className={styles.galleryFileStub}>
                            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
                                <path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" />
                                <polyline points="13 2 13 9 20 9" />
                            </svg>
                            <span>{getExt(file.original_name).toUpperCase() || 'FILE'}</span>
                        </div>
                    )}
                </div>
                <div className={styles.galleryCardMeta}>
                    <span className={styles.galleryCardName} title={file.original_name}>
                        {file.original_name}
                    </span>
                    <span className={styles.galleryCardSize}>
                        {fileService.formatFileSize(file.size)}
                    </span>
                </div>
            </button>

            <button
                type="button"
                className={styles.galleryDownloadBtn}
                title={`Download ${file.original_name}`}
                aria-label={`Download ${file.original_name}`}
                onClick={onDownload}
            >
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                    <polyline points="7 10 12 15 17 10" />
                    <line x1="12" y1="15" x2="12" y2="3" />
                </svg>
            </button>
        </div>
    );
}

interface PublicGalleryLightboxProps {
    token: string;
    items: PublicFileMeta[];
    index: number;
    onClose: () => void;
    onNavigate: (next: number) => void;
    onDownload: (file: PublicFileMeta) => void;
}

function PublicGalleryLightbox({
    token,
    items,
    index,
    onClose,
    onNavigate,
    onDownload,
}: PublicGalleryLightboxProps) {
    const file = items[index];
    const hasPrev = index > 0;
    const hasNext = index < items.length - 1;
    const dialogRef = useRef<HTMLDivElement>(null);

    useDialogA11y({
        isOpen: Boolean(file),
        containerRef: dialogRef,
        onClose,
    });

    useEffect(() => {
        const prevOverflow = document.body.style.overflow;
        document.body.style.overflow = 'hidden';
        const onKey = (e: KeyboardEvent) => {
            if (e.key === 'ArrowLeft' && index > 0) {
                e.preventDefault();
                onNavigate(index - 1);
            } else if (e.key === 'ArrowRight' && index < items.length - 1) {
                e.preventDefault();
                onNavigate(index + 1);
            }
        };
        window.addEventListener('keydown', onKey);
        return () => {
            document.body.style.overflow = prevOverflow;
            window.removeEventListener('keydown', onKey);
        };
    }, [index, items.length, onNavigate]);

    if (!file) return null;
    const isVid = isPublicVideo(file);
    const streamUrl = shareService.getPublicPreviewUrl(token, file.id);

    return (
        <div
            ref={dialogRef}
            className={styles.pubLightboxOverlay}
            role="dialog"
            aria-modal="true"
            aria-label={file.original_name}
        >
            <div className={styles.pubLightboxTopBar}>
                <div className={styles.pubLightboxTitleGroup}>
                    <span className={styles.pubLightboxCounter}>
                        {index + 1} / {items.length}
                    </span>
                    <span className={styles.pubLightboxName} title={file.original_name}>
                        {file.original_name}
                    </span>
                </div>
                <div className={styles.pubLightboxActions}>
                    <button
                        type="button"
                        className={styles.pubLightboxDownloadBtn}
                        onClick={() => onDownload(file)}
                    >
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                            <polyline points="7 10 12 15 17 10" />
                            <line x1="12" y1="15" x2="12" y2="3" />
                        </svg>
                        <span>Download</span>
                    </button>
                    <button
                        type="button"
                        className={styles.pubLightboxIconBtn}
                        onClick={onClose}
                        aria-label="Close lightbox"
                        title="Close (Esc)"
                    >
                        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                            <line x1="18" y1="6" x2="6" y2="18" />
                            <line x1="6" y1="6" x2="18" y2="18" />
                        </svg>
                    </button>
                </div>
            </div>

            <div
                className={styles.pubLightboxStage}
                onClick={(e) => {
                    if (e.target === e.currentTarget) onClose();
                }}
            >
                {hasPrev && (
                    <button
                        type="button"
                        className={`${styles.pubLightboxNav} ${styles.pubLightboxPrev}`}
                        onClick={(e) => {
                            e.stopPropagation();
                            onNavigate(index - 1);
                        }}
                        aria-label="Previous item"
                        title="Previous (←)"
                    >
                        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                            <polyline points="15 18 9 12 15 6" />
                        </svg>
                    </button>
                )}

                {isVid ? (
                    <video
                        key={file.id}
                        src={streamUrl}
                        controls
                        autoPlay
                        playsInline
                        className={styles.pubLightboxMedia}
                    />
                ) : (
                    <img
                        key={file.id}
                        src={streamUrl}
                        alt={file.original_name}
                        className={styles.pubLightboxMedia}
                    />
                )}

                {hasNext && (
                    <button
                        type="button"
                        className={`${styles.pubLightboxNav} ${styles.pubLightboxNext}`}
                        onClick={(e) => {
                            e.stopPropagation();
                            onNavigate(index + 1);
                        }}
                        aria-label="Next item"
                        title="Next (→)"
                    >
                        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                            <polyline points="9 18 15 12 9 6" />
                        </svg>
                    </button>
                )}
            </div>
        </div>
    );
}

export default function DownloadPage() {
    const { token } = useParams<{ token: string }>();
    const { theme, toggleTheme } = useTheme();
    const [share, setShare] = useState<PublicShareInfo | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);

    const [password, setPassword] = useState('');
    const [unlocking, setUnlocking] = useState(false);
    const [unlockError, setUnlockError] = useState<string | null>(null);

    const [modalPreviewFile, setModalPreviewFile] = useState<PublicFileMeta | null>(null);
    const [folderViewMode, setFolderViewMode] = useState<FolderViewMode>('list');
    const [galleryLightboxIndex, setGalleryLightboxIndex] = useState<number | null>(null);
    const [burned, setBurned] = useState(false);

    // Zero-Knowledge (#key=) state — key stays strictly client-side.
    const [hashKey, setHashKey] = useState<string>(() => extractKeyFromHash());
    const [manualKey, setManualKey] = useState('');
    const [zkBusy, setZkBusy] = useState<'download' | 'preview' | null>(null);
    const [zkStage, setZkStage] = useState<string | null>(null);
    const [zkError, setZkError] = useState<string | null>(null);
    const [zkPreview, setZkPreview] = useState<ZKDecryptedPreview | null>(null);
    const zkBlobUrlRef = useRef<string | null>(null);

    useEffect(() => {
        const consumeHashKey = () => {
            const key = extractKeyFromHash();
            if (key) {
                setHashKey(key);
                try {
                    window.history.replaceState(
                        null,
                        '',
                        window.location.pathname + window.location.search
                    );
                } catch {
                    // Ignore if history.replaceState is restricted
                }
            }
        };
        consumeHashKey();
        window.addEventListener('hashchange', consumeHashKey);
        return () => window.removeEventListener('hashchange', consumeHashKey);
    }, []);

    useEffect(() => {
        return () => {
            if (zkBlobUrlRef.current) {
                window.URL.revokeObjectURL(zkBlobUrlRef.current);
                zkBlobUrlRef.current = null;
            }
        };
    }, []);

    useEffect(() => {
        setBurned(false);
        setZkError(null);
        setZkStage(null);
        setGalleryLightboxIndex(null);
        if (zkBlobUrlRef.current) {
            window.URL.revokeObjectURL(zkBlobUrlRef.current);
            zkBlobUrlRef.current = null;
        }
        setZkPreview(null);
        if (token) {
            void loadShare(token);
        }
    }, [token]);

    const loadShare = async (shareToken: string) => {
        try {
            setLoading(true);
            setError(null);
            const data = await shareService.getPublicShare(shareToken);
            setShare(data);

            // Default shared folders to Gallery view when >= 50% of files are images and preview is allowed.
            if (data.share_type === 'folder' && !data.locked && data.files && data.files.length > 0) {
                const imageCount = data.files.filter(isPublicImage).length;
                const canPreview = Boolean(data.allow_preview && !data.burn_after_read);
                setFolderViewMode(canPreview && imageCount * 2 >= data.files.length ? 'gallery' : 'list');
            } else {
                setFolderViewMode('list');
            }
        } catch (err: unknown) {
            console.error('Failed to load shared item:', err);
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Failed to load shared link. It may have expired or been revoked.';
            setError(msg);
        } finally {
            setLoading(false);
        }
    };

    const handleUnlock = async (e: React.FormEvent) => {
        e.preventDefault();
        if (!token || !password.trim()) return;
        try {
            setUnlocking(true);
            setUnlockError(null);
            await shareService.unlockShare(token, password);
            setPassword('');
            await loadShare(token);
        } catch (err: unknown) {
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Incorrect password';
            setUnlockError(msg);
        } finally {
            setUnlocking(false);
        }
    };

    const triggerDownload = (url: string, filename?: string) => {
        const link = document.createElement('a');
        link.href = url;
        if (filename) {
            link.setAttribute('download', filename);
        }
        link.style.display = 'none';
        document.body.appendChild(link);
        link.click();
        link.remove();
    };

    const handleDownloadMain = () => {
        if (!token || !share) return;
        const url = shareService.getPublicDownloadUrl(token);
        const filename =
            share.share_type === 'folder'
                ? `${share.name || 'folder'}.zip`
                : share.file?.original_name || share.name;
        triggerDownload(url, filename);
        if (share.burn_after_read) {
            setBurned(true);
        }
    };

    const handleDownloadFolderFile = (file: PublicFileMeta) => {
        if (!token || !share) return;
        triggerDownload(shareService.getPublicDownloadUrl(token, file.id), file.original_name);
        if (share.burn_after_read) {
            setBurned(true);
        }
    };

    const effectiveZkKey = (hashKey || manualKey).trim();

    const handleZKDecrypt = async (mode: 'download' | 'preview') => {
        if (!token || !share) return;
        if (!effectiveZkKey) {
            setZkError('Decryption key is missing. Paste the key from the share URL #key= fragment.');
            return;
        }

        const declaredSize = share.file?.size ?? share.size ?? 0;
        if (declaredSize > MAX_ZK_BROWSER_DECRYPT_BYTES) {
            setZkError(
                `File (${fileService.formatFileSize(declaredSize)}) exceeds the 100 MiB browser WASM decryption limit.`
            );
            return;
        }

        setZkError(null);
        setZkBusy(mode);
        setZkStage('Downloading ciphertext...');

        let ctBytes: Uint8Array | null = null;
        let decryptedPlain: Uint8Array | null = null;
        let plainCopy: Uint8Array<ArrayBuffer> | null = null;

        try {
            const endpoint =
                mode === 'preview' && share.allow_preview
                    ? `/public/share/${encodeURIComponent(token)}/preview`
                    : `/public/share/${encodeURIComponent(token)}/download`;
            const resp = await api.get<ArrayBuffer>(endpoint, { responseType: 'arraybuffer' });

            if (resp.data.byteLength > MAX_ZK_BROWSER_DECRYPT_BYTES) {
                throw new Error(
                    `Encrypted payload (${fileService.formatFileSize(resp.data.byteLength)}) exceeds the 100 MiB browser WASM memory cap.`
                );
            }

            const headerObjKey =
                typeof resp.headers?.['x-0x40-object-key'] === 'string'
                    ? resp.headers['x-0x40-object-key']
                    : undefined;
            const objectKey = share.zk_object_key || headerObjKey || '';
            if (!objectKey) {
                throw new Error('Missing zk_object_key required to authenticate 0X40V2 ciphertext.');
            }

            setZkStage('Decrypting in browser via WebAssembly...');
            ctBytes = new Uint8Array(resp.data);
            const decrypted = await wasmCrypto.decryptZKFile(ctBytes, effectiveZkKey, objectKey);
            decryptedPlain = decrypted.plaintext;

            const filename = share.file?.original_name || share.name || 'decrypted-file';
            const rawMime = share.file?.mime_type || share.mime_type || 'application/octet-stream';
            plainCopy = new Uint8Array(decrypted.plaintext);
            const plainSize = plainCopy.byteLength;

            const { kind, blobMime } = classifyDecryptedPreview(filename, rawMime, plainCopy);

            if (mode === 'download') {
                const downloadBlob = new Blob([plainCopy], { type: 'application/octet-stream' });
                const url = window.URL.createObjectURL(downloadBlob);
                triggerDownload(url, filename);
                setTimeout(() => window.URL.revokeObjectURL(url), 5000);
                if (share.burn_after_read) {
                    setHashKey('');
                    setManualKey('');
                    setBurned(true);
                }
            } else {
                const previewBlob = new Blob([plainCopy], { type: blobMime });
                let text: string | undefined;
                if (kind === 'text' && plainSize <= MAX_ZK_TEXT_PREVIEW_BYTES) {
                    text = new TextDecoder('utf-8', { fatal: false }).decode(plainCopy);
                }
                if (zkBlobUrlRef.current) {
                    window.URL.revokeObjectURL(zkBlobUrlRef.current);
                }
                const blobUrl = window.URL.createObjectURL(previewBlob);
                zkBlobUrlRef.current = blobUrl;
                setZkPreview({
                    blobUrl,
                    kind,
                    text,
                    sha256: decrypted.sha256,
                    filename,
                    size: plainSize,
                });
            }
        } catch (err: unknown) {
            const msg =
                (err as { response?: { data?: { error?: string } }; message?: string })?.response?.data
                    ?.error ||
                (err as { message?: string })?.message ||
                'Decryption failed. Verify that the #key= fragment is intact and unmodified.';
            setZkError(msg);
        } finally {
            ctBytes?.fill(0);
            decryptedPlain?.fill(0);
            plainCopy?.fill(0);
            setZkBusy(null);
            setZkStage(null);
        }
    };

    const handleSaveZKPreview = () => {
        if (!zkPreview) return;
        triggerDownload(zkPreview.blobUrl, zkPreview.filename);
    };

    const folderFiles = useMemo(() => share?.files || [], [share?.files]);
    const folderHasImages = useMemo(
        () => folderFiles.some((f) => isPublicImage(f)),
        [folderFiles]
    );
    const folderMediaItems = useMemo(
        () => folderFiles.filter((f) => isPublicImage(f) || isPublicVideo(f)),
        [folderFiles]
    );

    if (loading) {
        return <FullPageLoader />;
    }

    const brandName = share?.instance_name?.trim() || '0x40 Cloud';
    const brandTagline = share?.instance_tagline?.trim() || '';

    const zkFilename = share?.file?.original_name || share?.name || 'file';
    const zkMime = share?.file?.mime_type || share?.mime_type || 'application/octet-stream';
    const zkPreviewable =
        Boolean(share?.is_zk) &&
        share?.allow_preview !== false &&
        !share?.burn_after_read &&
        detectDecryptedPreviewKindHint(zkFilename, zkMime) !== 'binary';

    const canInlinePreview =
        !!share &&
        !share.locked &&
        !share.is_zk &&
        !share.burn_after_read &&
        share.share_type === 'file' &&
        share.allow_preview &&
        !!share.file &&
        detectPreviewKind(share.file.original_name, share.file.mime_type) !== 'none';

    const folderTotalSize = folderFiles.reduce((sum, f) => sum + (f.size || 0), 0);
    const folderCanPreview = Boolean(share && !share.burn_after_read && share.allow_preview);

    const openFolderMediaInLightbox = (file: PublicFileMeta) => {
        const idx = folderMediaItems.findIndex((m) => m.id === file.id);
        if (idx >= 0) {
            setGalleryLightboxIndex(idx);
        } else {
            setModalPreviewFile(file);
        }
    };

    const burnWarningBanner = share?.burn_after_read ? (
        <div className={styles.burnBanner} role="alert">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 0 0 2.5 2.5z" />
            </svg>
            <span>Burn after read — link self-destructs permanently after download</span>
        </div>
    ) : null;

    const senderNoteCallout =
        share && !share.locked && share.sender_note?.trim() ? (
            <div className={styles.senderNoteCard}>
                <span className={styles.senderNoteLabel}>Note from sender</span>
                <p className={styles.senderNoteText}>{share.sender_note}</p>
            </div>
        ) : null;

    return (
        <div className={styles.container}>
            <header className={styles.header}>
                <div className={styles.brand}>
                    <Logo width={36} height={36} />
                    <div className={styles.brandText}>
                        <span>{brandName}</span>
                        {brandTagline && (
                            <span className={styles.brandTagline}>{brandTagline}</span>
                        )}
                    </div>
                </div>
                <button
                    type="button"
                    className={styles.themeBtn}
                    onClick={toggleTheme}
                    title={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
                    aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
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
                        <div className={styles.error}>
                            <h3>Unavailable</h3>
                            <p>{error}</p>
                        </div>
                    </div>
                ) : !share ? (
                    <div className={styles.card}>
                        <div className={styles.error}>
                            <p>Shared resource not found</p>
                        </div>
                    </div>
                ) : burned ? (
                    <div className={styles.card}>
                        <div className={`${styles.iconWrapper} ${styles.burnedIcon}`}>
                            <svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                <path d="M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 0 0 2.5 2.5z" />
                            </svg>
                        </div>
                        <div className={styles.fileInfo}>
                            <span className={`${styles.badge} ${styles.burnBadge}`}>Self-Destructed</span>
                            <h1>Downloaded — this link has now self-destructed</h1>
                            <p>
                                Your download of &ldquo;{share.file?.original_name || share.name || 'this file'}&rdquo; has started. This link has been permanently removed and can no longer be accessed.
                            </p>
                        </div>
                    </div>
                ) : share.locked ? (
                    <div className={styles.card}>
                        <div className={styles.iconWrapper}>
                            <svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                            </svg>
                        </div>
                        <div className={styles.fileInfo}>
                            <span className={styles.badge}>
                                {share.is_zk
                                    ? 'Zero-Knowledge Protected File'
                                    : share.share_type === 'folder'
                                      ? 'Protected Folder'
                                      : 'Protected File'}
                            </span>
                            <h1>{share.name || 'Password Required'}</h1>
                            <p>Enter the password to access this shared link.</p>
                        </div>

                        {burnWarningBanner}

                        {unlockError && <div className={styles.inlineError}>{unlockError}</div>}

                        <form className={styles.unlockForm} onSubmit={handleUnlock}>
                            <input
                                id="share-unlock-password"
                                type="password"
                                placeholder="Enter password"
                                aria-label="Share password"
                                autoComplete="current-password"
                                value={password}
                                onChange={(e) => setPassword(e.target.value)}
                                autoFocus
                                required
                            />
                            <button type="submit" className={styles.downloadButton} disabled={unlocking}>
                                {unlocking ? 'Unlocking...' : 'Unlock'}
                            </button>
                        </form>
                    </div>
                ) : share.is_zk ? (
                    <div className={zkPreview ? styles.wideCard : styles.card}>
                        {burnWarningBanner}

                        <div className={styles.zkBadgeBanner}>
                            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                            </svg>
                            <span>Zero-Knowledge E2EE · Decrypted in browser</span>
                        </div>

                        {senderNoteCallout}

                        {!zkPreview ? (
                            <>
                                <div className={styles.iconWrapper}>
                                    <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                        <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                                        <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                                    </svg>
                                </div>

                                <div className={styles.fileInfo}>
                                    <h1>{zkFilename}</h1>
                                    <p>
                                        {fileService.formatFileSize(share.file?.size ?? share.size ?? 0)}
                                        {share.limit ? ` • ${share.downloads ?? 0}/${share.limit} downloads` : ''}
                                        {share.expires_at ? ` • Expires ${new Date(share.expires_at).toLocaleDateString()}` : ''}
                                    </p>
                                </div>

                                {!hashKey && (
                                    <div className={styles.zkKeyPrompt}>
                                        <label htmlFor="zk-manual-key">
                                            Decryption key missing from URL <code>#key=</code> fragment
                                        </label>
                                        <input
                                            id="zk-manual-key"
                                            type="password"
                                            placeholder="Paste decryption key"
                                            value={manualKey}
                                            onChange={(e) => setManualKey(e.target.value)}
                                            autoComplete="off"
                                            spellCheck={false}
                                        />
                                    </div>
                                )}

                                {zkError && <div className={styles.inlineError}>{zkError}</div>}

                                {zkStage && (
                                    <div className={styles.zkStageBar}>
                                        <span className={styles.zkDot} aria-hidden="true" />
                                        <span>{zkStage}</span>
                                    </div>
                                )}

                                <div className={styles.zkActionsStack}>
                                    <button
                                        type="button"
                                        className={styles.downloadButton}
                                        onClick={() => void handleZKDecrypt('download')}
                                        disabled={zkBusy !== null || !effectiveZkKey}
                                    >
                                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                                            <polyline points="7 10 12 15 17 10" />
                                            <line x1="12" y1="15" x2="12" y2="3" />
                                        </svg>
                                        <span>
                                            {zkBusy === 'download'
                                                ? 'Decrypting...'
                                                : share.burn_after_read
                                                  ? 'Decrypt, Download & Burn Link'
                                                  : 'Decrypt & Download'}
                                        </span>
                                    </button>

                                    {zkPreviewable && (
                                        <button
                                            type="button"
                                            className={styles.secondaryFullBtn}
                                            onClick={() => void handleZKDecrypt('preview')}
                                            disabled={zkBusy !== null || !effectiveZkKey}
                                        >
                                            {zkBusy === 'preview' ? 'Decrypting...' : 'Decrypt & Preview'}
                                        </button>
                                    )}
                                </div>
                            </>
                        ) : (
                            <>
                                <div className={styles.wideHeader}>
                                    <div className={styles.wideTitleGroup}>
                                        <div className={styles.smallIcon}>
                                            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                                <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                                                <path d="M7 11V7a5 5 0 0 1 9.9-1" />
                                            </svg>
                                        </div>
                                        <div className={styles.wideTitleText}>
                                            <h1>{zkPreview.filename}</h1>
                                            <p>
                                                {fileService.formatFileSize(zkPreview.size)} · Decrypted locally · SHA-256{' '}
                                                <code>{zkPreview.sha256.slice(0, 12)}…</code>
                                            </p>
                                        </div>
                                    </div>
                                    <button type="button" className={styles.primaryActionBtn} onClick={handleSaveZKPreview}>
                                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                                            <polyline points="7 10 12 15 17 10" />
                                            <line x1="12" y1="15" x2="12" y2="3" />
                                        </svg>
                                        <span>Save decrypted file</span>
                                    </button>
                                </div>

                                <div className={styles.zkPreviewBox}>
                                    {zkPreview.kind === 'image' && (
                                        <img
                                            src={zkPreview.blobUrl}
                                            alt={zkPreview.filename}
                                            className={styles.zkPreviewImg}
                                        />
                                    )}
                                    {zkPreview.kind === 'pdf' && (
                                        <div className={styles.zkPdfWrap}>
                                            <div className={styles.zkPdfFallbackBar}>
                                                <span>Sandboxed PDF preview (scripts disabled). If your browser blocks inline PDF viewing, download the file directly.</span>
                                                <button
                                                    type="button"
                                                    className={styles.secondaryBtn}
                                                    onClick={handleSaveZKPreview}
                                                >
                                                    Download PDF
                                                </button>
                                            </div>
                                            <iframe
                                                sandbox=""
                                                src={zkPreview.blobUrl}
                                                title={zkPreview.filename}
                                                className={styles.zkPreviewPdf}
                                            />
                                        </div>
                                    )}
                                    {zkPreview.kind === 'text' && zkPreview.text !== undefined && (
                                        <pre className={styles.zkPreviewText}>{zkPreview.text}</pre>
                                    )}
                                    {(zkPreview.kind === 'binary' ||
                                        (zkPreview.kind === 'text' && zkPreview.text === undefined)) && (
                                        <div className={styles.zkBinaryReady}>
                                            <span>
                                                Inline preview is unavailable for this file ({fileService.formatFileSize(zkPreview.size)}). Save the decrypted file locally to view it safely.
                                            </span>
                                            <button
                                                type="button"
                                                className={styles.secondaryBtn}
                                                onClick={handleSaveZKPreview}
                                            >
                                                Download file
                                            </button>
                                        </div>
                                    )}
                                </div>
                            </>
                        )}
                    </div>
                ) : share.share_type === 'folder' ? (
                    <div className={styles.wideCard}>
                        {burnWarningBanner}
                        <div className={styles.wideHeader}>
                            <div className={styles.wideTitleGroup}>
                                <div className={`${styles.smallIcon} ${styles.folderIcon}`}>
                                    <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                        <path d="M3 7C3 5.89543 3.89543 5 5 5H9L11 7H19C20.1046 7 21 7.89543 21 9V17C21 18.1046 20.1046 19 19 19H5C3.89543 19 3 18.1046 3 17V7Z" />
                                    </svg>
                                </div>
                                <div className={styles.wideTitleText}>
                                    <h1>{share.name || 'Shared Folder'}</h1>
                                    <p>
                                        {folderFiles.length} file{folderFiles.length !== 1 ? 's' : ''} •{' '}
                                        {fileService.formatFileSize(folderTotalSize)}
                                        {share.expires_at ? ` • Expires ${new Date(share.expires_at).toLocaleDateString()}` : ''}
                                    </p>
                                </div>
                            </div>

                            <div className={styles.folderHeaderActions}>
                                {folderHasImages && folderCanPreview && (
                                    <div className={styles.viewToggle} role="tablist" aria-label="Folder view mode">
                                        <button
                                            type="button"
                                            role="tab"
                                            aria-selected={folderViewMode === 'gallery'}
                                            className={`${styles.viewToggleBtn} ${folderViewMode === 'gallery' ? styles.viewToggleActive : ''}`}
                                            onClick={() => setFolderViewMode('gallery')}
                                        >
                                            Gallery
                                        </button>
                                        <button
                                            type="button"
                                            role="tab"
                                            aria-selected={folderViewMode === 'list'}
                                            className={`${styles.viewToggleBtn} ${folderViewMode === 'list' ? styles.viewToggleActive : ''}`}
                                            onClick={() => setFolderViewMode('list')}
                                        >
                                            List
                                        </button>
                                    </div>
                                )}

                                <button type="button" className={styles.primaryActionBtn} onClick={handleDownloadMain}>
                                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                        <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                                        <polyline points="7 10 12 15 17 10" />
                                        <line x1="12" y1="15" x2="12" y2="3" />
                                    </svg>
                                    <span>Download All (ZIP)</span>
                                </button>
                            </div>
                        </div>

                        {senderNoteCallout}

                        {folderFiles.length === 0 ? (
                            <div className={styles.emptyFolder}>This shared folder is empty.</div>
                        ) : folderViewMode === 'gallery' && folderHasImages && folderCanPreview && token ? (
                            <div className={styles.galleryGrid}>
                                {folderFiles.map((f) => (
                                    <PublicGalleryCard
                                        key={f.id}
                                        token={token}
                                        file={f}
                                        canPreview={folderCanPreview}
                                        onOpenMedia={() => openFolderMediaInLightbox(f)}
                                        onPreviewOther={() => setModalPreviewFile(f)}
                                        onDownload={() => handleDownloadFolderFile(f)}
                                    />
                                ))}
                            </div>
                        ) : (
                            <div className={styles.folderFileList}>
                                {folderFiles.map((f) => {
                                    const isMedia = isPublicImage(f) || isPublicVideo(f);
                                    const canPreviewItem =
                                        folderCanPreview &&
                                        (isMedia || detectPreviewKind(f.original_name, f.mime_type) !== 'none');
                                    return (
                                        <div key={f.id} className={styles.folderFileRow}>
                                            <div className={styles.folderFileInfo}>
                                                <span className={styles.folderFileName} title={f.original_name}>
                                                    {f.original_name}
                                                </span>
                                                <span className={styles.folderFileMeta}>
                                                    {fileService.formatFileSize(f.size)}
                                                    {f.virtual_path && f.virtual_path !== '/' ? ` • ${f.virtual_path}` : ''}
                                                </span>
                                            </div>
                                            <div className={styles.folderFileActions}>
                                                {canPreviewItem && (
                                                    <button
                                                        type="button"
                                                        className={styles.secondaryBtn}
                                                        onClick={() =>
                                                            isMedia ? openFolderMediaInLightbox(f) : setModalPreviewFile(f)
                                                        }
                                                    >
                                                        Preview
                                                    </button>
                                                )}
                                                <button
                                                    type="button"
                                                    className={styles.secondaryBtn}
                                                    onClick={() => handleDownloadFolderFile(f)}
                                                >
                                                    Download
                                                </button>
                                            </div>
                                        </div>
                                    );
                                })}
                            </div>
                        )}
                    </div>
                ) : canInlinePreview && share.file && token ? (
                    <div className={styles.wideCard}>
                        <div className={styles.wideHeader}>
                            <div className={styles.wideTitleGroup}>
                                <div className={styles.smallIcon}>
                                    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                        <path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" />
                                        <polyline points="13 2 13 9 20 9" />
                                    </svg>
                                </div>
                                <div className={styles.wideTitleText}>
                                    <h1>{share.file.original_name}</h1>
                                    <p>
                                        {fileService.formatFileSize(share.file.size)}
                                        {share.limit ? ` • ${share.downloads ?? 0}/${share.limit} downloads` : ''}
                                        {share.expires_at ? ` • Expires ${new Date(share.expires_at).toLocaleDateString()}` : ''}
                                    </p>
                                </div>
                            </div>
                            <button type="button" className={styles.primaryActionBtn} onClick={handleDownloadMain}>
                                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                    <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                                    <polyline points="7 10 12 15 17 10" />
                                    <line x1="12" y1="15" x2="12" y2="3" />
                                </svg>
                                <span>Download</span>
                            </button>
                        </div>

                        {senderNoteCallout}

                        <Suspense fallback={<FullPageLoader />}>
                            <FilePreview
                                file={share.file}
                                customStreamUrl={shareService.getPublicPreviewUrl(token)}
                                customDownloadUrl={shareService.getPublicDownloadUrl(token)}
                                inline
                            />
                        </Suspense>
                    </div>
                ) : (
                    <div className={styles.card}>
                        {burnWarningBanner}

                        <div className={styles.iconWrapper}>
                            <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                <path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"></path>
                                <polyline points="13 2 13 9 20 9"></polyline>
                            </svg>
                        </div>

                        <div className={styles.fileInfo}>
                            <h1>{share.file?.original_name || share.name || 'Shared file'}</h1>
                            <p>
                                {fileService.formatFileSize(share.file?.size ?? share.size ?? 0)}
                                {share.limit ? ` • ${share.downloads ?? 0}/${share.limit} downloads` : ''}
                                {share.expires_at ? ` • Expires ${new Date(share.expires_at).toLocaleDateString()}` : ''}
                            </p>
                        </div>

                        {senderNoteCallout}

                        <button type="button" className={styles.downloadButton} onClick={handleDownloadMain}>
                            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path>
                                <polyline points="7 10 12 15 17 10"></polyline>
                                <line x1="12" y1="15" x2="12" y2="3"></line>
                            </svg>
                            <span>{share.burn_after_read ? 'Download & Burn Link' : 'Download'}</span>
                        </button>
                    </div>
                )}
            </main>

            {galleryLightboxIndex !== null && token && folderMediaItems[galleryLightboxIndex] && (
                <PublicGalleryLightbox
                    token={token}
                    items={folderMediaItems}
                    index={galleryLightboxIndex}
                    onClose={() => setGalleryLightboxIndex(null)}
                    onNavigate={(nextIdx) => setGalleryLightboxIndex(nextIdx)}
                    onDownload={handleDownloadFolderFile}
                />
            )}

            {modalPreviewFile && token && (
                <Suspense fallback={null}>
                    <FilePreview
                        file={modalPreviewFile}
                        customStreamUrl={shareService.getPublicPreviewUrl(token, modalPreviewFile.id)}
                        customDownloadUrl={shareService.getPublicDownloadUrl(token, modalPreviewFile.id)}
                        onClose={() => setModalPreviewFile(null)}
                    />
                </Suspense>
            )}
        </div>
    );
}
