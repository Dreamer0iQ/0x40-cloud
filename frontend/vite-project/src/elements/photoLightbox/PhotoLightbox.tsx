import { useEffect, useId, useState, useRef, useCallback } from 'react';
import type { FileMetadata } from '../../types/file';
import { fileService } from '../../services/fileService';
import { isVideoMedia } from '../../utils/mediaUtils';
import { copyTextToClipboard } from '../../utils/clipboard';
import { isTopMostDialog, useDialogA11y } from '../../hooks/useDialogA11y';
import DataPulseLoader from '../Logo/DataPulseLoader';
import styles from './photoLightbox.module.scss';

interface PhotoLightboxProps {
    photos: FileMetadata[];
    currentIndex: number;
    onClose: () => void;
    onNavigate: (newIndex: number) => void;
    onToggleStar: (photo: FileMetadata) => void | Promise<void>;
    onShare: (photo: FileMetadata) => void;
    onDelete?: (photo: FileMetadata) => void | Promise<void>;
    shortcutsDisabled?: boolean;
}

const MIN_ZOOM = 1;
const MAX_ZOOM = 4;
const ZOOM_STEP = 0.5;

function isHeicFile(file: FileMetadata): boolean {
    const ext = file.original_name.split('.').pop()?.toLowerCase() || '';
    const mime = (file.mime_type || '').toLowerCase();
    return ext === 'heic' || ext === 'heif' || mime === 'image/heic' || mime === 'image/heif';
}

function formatCameraLabel(make?: string, model?: string): string {
    const cleanMake = (make || '').trim();
    const cleanModel = (model || '').trim();
    if (!cleanMake && !cleanModel) return '';
    if (!cleanMake) return cleanModel;
    if (!cleanModel) return cleanMake;
    if (cleanModel.toLowerCase().startsWith(cleanMake.toLowerCase())) {
        return cleanModel;
    }
    return `${cleanMake} ${cleanModel}`;
}

function isEditableFocused(): boolean {
    const el = document.activeElement;
    if (!el || !(el instanceof HTMLElement)) return false;
    const tag = el.tagName.toLowerCase();
    return tag === 'input' || tag === 'textarea' || tag === 'select' || el.isContentEditable;
}

function isMediaElementFocused(target?: EventTarget | null): boolean {
    const isMediaEl = (el: unknown): boolean => {
        if (!el || !(el instanceof HTMLElement)) return false;
        const tag = el.tagName.toLowerCase();
        return tag === 'video' || tag === 'audio';
    };
    return isMediaEl(document.activeElement) || isMediaEl(target);
}

export default function PhotoLightbox({
    photos,
    currentIndex,
    onClose,
    onNavigate,
    onToggleStar,
    onShare,
    onDelete,
    shortcutsDisabled = false,
}: PhotoLightboxProps) {
    const photo = photos[currentIndex];
    const total = photos.length;
    const isVideo = photo ? isVideoMedia(photo) : false;

    const [zoom, setZoom] = useState(1);
    const [pan, setPan] = useState({ x: 0, y: 0 });
    const [isPanning, setIsPanning] = useState(false);
    const [infoOpen, setInfoOpen] = useState(false);
    const [deleting, setDeleting] = useState(false);
    const [copiedField, setCopiedField] = useState<'gps' | 'sha256' | null>(null);

    const [resolvedUrl, setResolvedUrl] = useState<string | null>(null);
    const [mediaLoading, setMediaLoading] = useState(true);
    const [mediaError, setMediaError] = useState<string | null>(null);

    const panStartRef = useRef<{ x: number; y: number; panX: number; panY: number } | null>(null);
    const touchStartRef = useRef<{ x: number; y: number } | null>(null);
    const dialogRef = useRef<HTMLDivElement>(null);
    const infoDrawerId = useId();

    useDialogA11y({
        isOpen: Boolean(photo),
        containerRef: dialogRef,
        onClose,
        closeOnEscape: false,
        disabled: shortcutsDisabled,
    });

    const hasPrev = currentIndex > 0;
    const hasNext = currentIndex < total - 1;

    const goPrev = useCallback(() => {
        if (currentIndex > 0) {
            onNavigate(currentIndex - 1);
        }
    }, [currentIndex, onNavigate]);

    const goNext = useCallback(() => {
        if (currentIndex < total - 1) {
            onNavigate(currentIndex + 1);
        }
    }, [currentIndex, total, onNavigate]);

    const zoomIn = useCallback(() => {
        if (isVideo) return;
        setZoom((z) => Math.min(MAX_ZOOM, Math.round((z + ZOOM_STEP) * 10) / 10));
    }, [isVideo]);

    const zoomOut = useCallback(() => {
        if (isVideo) return;
        setZoom((z) => {
            const next = Math.max(MIN_ZOOM, Math.round((z - ZOOM_STEP) * 10) / 10);
            if (next === 1) {
                setPan({ x: 0, y: 0 });
            }
            return next;
        });
    }, [isVideo]);

    const resetZoom = useCallback(() => {
        setZoom(1);
        setPan({ x: 0, y: 0 });
    }, []);

    const handleDeleteCurrent = useCallback(async () => {
        if (!photo || !onDelete || deleting) return;
        try {
            setDeleting(true);
            await onDelete(photo);
        } finally {
            setDeleting(false);
        }
    }, [photo, onDelete, deleting]);

    const copyValue = async (text: string, field: 'gps' | 'sha256') => {
        const ok = await copyTextToClipboard(text);
        if (ok) {
            setCopiedField(field);
            setTimeout(() => setCopiedField((cur) => (cur === field ? null : cur)), 1800);
        }
    };

    // Lock body scroll while lightbox is open
    useEffect(() => {
        const previousOverflow = document.body.style.overflow;
        document.body.style.overflow = 'hidden';
        return () => {
            document.body.style.overflow = previousOverflow;
        };
    }, []);

    // Reset zoom/pan and load full-res image or video stream (with lazy heic2any fallback)
    const photoId = photo?.id;
    const photoSize = photo?.size ?? 0;
    const isHeic = photo ? isHeicFile(photo) : false;

    useEffect(() => {
        if (!photoId) return;
        let cancelled = false;
        let objectUrl: string | null = null;
        const abortController = new AbortController();
        const MAX_HEIC_PREVIEW_BYTES = 25 * 1024 * 1024; // 25 MiB cap before heic2any

        setZoom(1);
        setPan({ x: 0, y: 0 });
        setMediaError(null);
        setMediaLoading(true);
        setCopiedField(null);

        const streamUrl = fileService.getStreamUrl(photoId);

        if (isVideo || !isHeic) {
            setResolvedUrl(streamUrl);
            return;
        }

        setResolvedUrl(null);
        if (photoSize > MAX_HEIC_PREVIEW_BYTES) {
            setMediaError('HEIC image exceeds the 25 MB browser preview limit. Please download the original.');
            setMediaLoading(false);
            return;
        }

        const convertHeic = async () => {
            try {
                const resp = await fetch(streamUrl, {
                    credentials: 'include',
                    signal: abortController.signal,
                });
                if (!resp.ok) {
                    throw new Error(`HTTP ${resp.status}`);
                }
                const contentLength = Number(resp.headers.get('content-length') || '0');
                if (contentLength > MAX_HEIC_PREVIEW_BYTES) {
                    throw new Error('HEIC_TOO_LARGE');
                }
                const rawBlob = await resp.blob();
                if (cancelled || abortController.signal.aborted) return;
                if (rawBlob.size > MAX_HEIC_PREVIEW_BYTES) {
                    throw new Error('HEIC_TOO_LARGE');
                }
                const { default: heic2any } = await import('heic2any');
                if (cancelled || abortController.signal.aborted) return;
                const heicBlob = new Blob([rawBlob], { type: 'image/heic' });
                const converted = await heic2any({
                    blob: heicBlob,
                    toType: 'image/jpeg',
                    quality: 0.88,
                });
                if (cancelled) return;
                const outBlob = Array.isArray(converted) ? converted[0] : converted;
                objectUrl = URL.createObjectURL(outBlob);
                setResolvedUrl(objectUrl);
            } catch (err) {
                if (cancelled || abortController.signal.aborted) return;
                if (err instanceof Error && err.message === 'HEIC_TOO_LARGE') {
                    setMediaError('HEIC image exceeds the 25 MB browser preview limit. Please download the original.');
                    setMediaLoading(false);
                    return;
                }
                console.error('Failed to convert HEIC in lightbox:', err);
                setMediaError('Unable to decode HEIC image in browser');
                setMediaLoading(false);
            }
        };

        void convertHeic();

        return () => {
            cancelled = true;
            abortController.abort();
            if (objectUrl) {
                URL.revokeObjectURL(objectUrl);
            }
        };
    }, [photoId, photoSize, isVideo, isHeic]);

    // Preload immediate neighbor images subtly for instant switching (skip videos & HEIC)
    useEffect(() => {
        const neighbors = [photos[currentIndex - 1], photos[currentIndex + 1]].filter(
            (p): p is FileMetadata => !!p && !isHeicFile(p) && !isVideoMedia(p)
        );
        const preloaded: HTMLImageElement[] = neighbors.map((neighbor) => {
            const img = new Image();
            img.src = fileService.getStreamUrl(neighbor.id);
            return img;
        });
        return () => {
            preloaded.forEach((img) => {
                img.src = '';
            });
        };
    }, [photos, currentIndex]);

    // Keyboard shortcuts
    useEffect(() => {
        if (!photo) return;
        const handleKeyDown = (e: KeyboardEvent) => {
            if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return;
            if (shortcutsDisabled || isEditableFocused()) return;
            if (document.querySelector('[role="menu"]')) return;
            if (dialogRef.current && !isTopMostDialog(dialogRef.current)) return;

            if (
                isMediaElementFocused(e.target) &&
                (e.key === 'ArrowLeft' || e.key === 'ArrowRight' || e.key === ' ')
            ) {
                return;
            }

            if (e.key === 'Escape') {
                e.preventDefault();
                onClose();
            } else if (e.key === 'ArrowLeft') {
                e.preventDefault();
                goPrev();
            } else if (e.key === 'ArrowRight') {
                e.preventDefault();
                goNext();
            } else if (e.key === 's' || e.key === 'S') {
                e.preventDefault();
                void onToggleStar(photo);
            } else if (e.key === 'l' || e.key === 'L') {
                e.preventDefault();
                onShare(photo);
            } else if (e.key === 'i' || e.key === 'I') {
                e.preventDefault();
                setInfoOpen((prev) => !prev);
            } else if (e.key === 'Delete' && onDelete) {
                e.preventDefault();
                void handleDeleteCurrent();
            } else if (!isVideo && (e.key === '+' || e.key === '=')) {
                e.preventDefault();
                zoomIn();
            } else if (!isVideo && (e.key === '-' || e.key === '_')) {
                e.preventDefault();
                zoomOut();
            } else if (!isVideo && e.key === '0') {
                e.preventDefault();
                resetZoom();
            }
        };

        window.addEventListener('keydown', handleKeyDown);
        return () => window.removeEventListener('keydown', handleKeyDown);
    }, [
        photo,
        isVideo,
        shortcutsDisabled,
        onClose,
        goPrev,
        goNext,
        onToggleStar,
        onShare,
        onDelete,
        handleDeleteCurrent,
        zoomIn,
        zoomOut,
        resetZoom,
    ]);

    if (!photo) return null;

    const handleDoubleClick = () => {
        if (isVideo) return;
        if (zoom > 1) {
            resetZoom();
        } else {
            setZoom(2);
            setPan({ x: 0, y: 0 });
        }
    };

    const handlePointerDown = (e: React.PointerEvent) => {
        if (isVideo || zoom <= 1) return;
        e.preventDefault();
        setIsPanning(true);
        panStartRef.current = {
            x: e.clientX,
            y: e.clientY,
            panX: pan.x,
            panY: pan.y,
        };
        (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
    };

    const handlePointerMove = (e: React.PointerEvent) => {
        if (!isPanning || !panStartRef.current) return;
        const dx = e.clientX - panStartRef.current.x;
        const dy = e.clientY - panStartRef.current.y;
        setPan({
            x: panStartRef.current.panX + dx,
            y: panStartRef.current.panY + dy,
        });
    };

    const handlePointerUp = () => {
        setIsPanning(false);
        panStartRef.current = null;
    };

    const handleTouchStart = (e: React.TouchEvent) => {
        if (zoom > 1 || e.touches.length !== 1) return;
        touchStartRef.current = {
            x: e.touches[0].clientX,
            y: e.touches[0].clientY,
        };
    };

    const handleTouchEnd = (e: React.TouchEvent) => {
        if (zoom > 1 || !touchStartRef.current || e.changedTouches.length !== 1) {
            touchStartRef.current = null;
            return;
        }
        const dx = e.changedTouches[0].clientX - touchStartRef.current.x;
        const dy = e.changedTouches[0].clientY - touchStartRef.current.y;
        touchStartRef.current = null;

        if (Math.abs(dx) > 50 && Math.abs(dx) > Math.abs(dy) * 1.2) {
            if (dx < 0) {
                goNext();
            } else {
                goPrev();
            }
        }
    };

    const handleDownload = () => {
        void fileService.downloadFile(photo.id, photo.original_name);
    };

    const cameraLabel = formatCameraLabel(photo.camera_make, photo.camera_model);
    const hasDimensions =
        typeof photo.media_width === 'number' &&
        photo.media_width > 0 &&
        typeof photo.media_height === 'number' &&
        photo.media_height > 0;
    const hasGPS =
        typeof photo.gps_lat === 'number' &&
        typeof photo.gps_lon === 'number' &&
        !Number.isNaN(photo.gps_lat) &&
        !Number.isNaN(photo.gps_lon);
    const gpsString = hasGPS
        ? `${photo.gps_lat!.toFixed(5)}, ${photo.gps_lon!.toFixed(5)}`
        : '';

    return (
        <div ref={dialogRef} className={styles.overlay} role="dialog" aria-modal="true" aria-label={photo.original_name}>
            {/* Top Bar */}
            <div className={styles.topBar}>
                <div className={styles.topLeft}>
                    <span className={styles.counter}>
                        {currentIndex + 1} / {total}
                    </span>
                    {isVideo && <span className={styles.videoPill}>VIDEO</span>}
                    <span className={styles.filename} title={photo.original_name}>
                        {photo.original_name}
                    </span>
                </div>

                <div className={styles.topActions}>
                    {!isVideo && (
                        <div className={styles.zoomGroup}>
                            <button
                                type="button"
                                className={styles.iconBtn}
                                onClick={zoomOut}
                                disabled={zoom <= MIN_ZOOM}
                                title="Zoom out (-)"
                                aria-label="Zoom out"
                            >
                                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
                                    <line x1="5" y1="12" x2="19" y2="12" />
                                </svg>
                            </button>
                            <button
                                type="button"
                                className={styles.zoomLabel}
                                onClick={resetZoom}
                                title="Reset zoom (0)"
                            >
                                {Math.round(zoom * 100)}%
                            </button>
                            <button
                                type="button"
                                className={styles.iconBtn}
                                onClick={zoomIn}
                                disabled={zoom >= MAX_ZOOM}
                                title="Zoom in (+)"
                                aria-label="Zoom in"
                            >
                                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
                                    <line x1="12" y1="5" x2="12" y2="19" />
                                    <line x1="5" y1="12" x2="19" y2="12" />
                                </svg>
                            </button>
                        </div>
                    )}

                    <button
                        type="button"
                        className={`${styles.iconBtn} ${photo.is_starred ? styles.starredBtn : ''}`}
                        onClick={() => void onToggleStar(photo)}
                        title={photo.is_starred ? 'Unstar (S)' : 'Star (S)'}
                        aria-label="Toggle star"
                        aria-pressed={Boolean(photo.is_starred)}
                    >
                        <svg width="18" height="18" viewBox="0 0 24 24" fill={photo.is_starred ? 'currentColor' : 'none'} stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                            <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
                        </svg>
                    </button>

                    <button
                        type="button"
                        className={styles.iconBtn}
                        onClick={() => onShare(photo)}
                        title="Share (L)"
                        aria-label="Share"
                    >
                        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                            <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" />
                            <polyline points="15 3 21 3 21 9" />
                            <line x1="10" y1="14" x2="21" y2="3" />
                        </svg>
                    </button>

                    <button
                        type="button"
                        className={styles.iconBtn}
                        onClick={handleDownload}
                        title="Download"
                        aria-label="Download"
                    >
                        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                            <polyline points="7 10 12 15 17 10" />
                            <line x1="12" y1="15" x2="12" y2="3" />
                        </svg>
                    </button>

                    {onDelete && (
                        <button
                            type="button"
                            className={`${styles.iconBtn} ${styles.dangerBtn}`}
                            onClick={() => void handleDeleteCurrent()}
                            disabled={deleting}
                            title="Move to trash (Del)"
                            aria-label="Move to trash"
                        >
                            <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                <polyline points="3 6 5 6 21 6" />
                                <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
                            </svg>
                        </button>
                    )}

                    <button
                        type="button"
                        className={`${styles.iconBtn} ${infoOpen ? styles.activeBtn : ''}`}
                        onClick={() => setInfoOpen((prev) => !prev)}
                        title="EXIF & Info (I)"
                        aria-label="Toggle EXIF and info drawer"
                        aria-expanded={infoOpen}
                        aria-controls={infoOpen ? infoDrawerId : undefined}
                    >
                        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                            <circle cx="12" cy="12" r="10" />
                            <line x1="12" y1="16" x2="12" y2="12" />
                            <line x1="12" y1="8" x2="12.01" y2="8" />
                        </svg>
                    </button>

                    <button
                        type="button"
                        className={styles.iconBtn}
                        onClick={onClose}
                        title="Close (Esc)"
                        aria-label="Close lightbox"
                    >
                        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                            <line x1="18" y1="6" x2="6" y2="18" />
                            <line x1="6" y1="6" x2="18" y2="18" />
                        </svg>
                    </button>
                </div>
            </div>

            {/* Body */}
            <div className={styles.body}>
                <div
                    className={styles.stage}
                    onClick={(e) => {
                        if (e.target === e.currentTarget) {
                            onClose();
                        }
                    }}
                    onTouchStart={handleTouchStart}
                    onTouchEnd={handleTouchEnd}
                >
                    {hasPrev && (
                        <button
                            type="button"
                            className={`${styles.navBtn} ${styles.navPrev}`}
                            onClick={(e) => {
                                e.stopPropagation();
                                goPrev();
                            }}
                            title="Previous (←)"
                            aria-label="Previous item"
                        >
                            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                <polyline points="15 18 9 12 15 6" />
                            </svg>
                        </button>
                    )}

                    {mediaLoading && !mediaError && (
                        <div className={styles.loaderOverlay}>
                            <DataPulseLoader width={48} height={48} />
                        </div>
                    )}

                    {mediaError ? (
                        <div className={styles.errorState}>
                            <p>{mediaError}</p>
                            <button type="button" onClick={handleDownload}>
                                Download Original
                            </button>
                        </div>
                    ) : resolvedUrl && isVideo ? (
                        <video
                            key={photo.id}
                            src={resolvedUrl}
                            controls
                            autoPlay
                            playsInline
                            className={styles.videoPlayer}
                            style={{ opacity: mediaLoading ? 0 : 1 }}
                            onLoadedData={() => setMediaLoading(false)}
                            onCanPlay={() => setMediaLoading(false)}
                            onError={() => {
                                setMediaLoading(false);
                                setMediaError('Failed to stream video');
                            }}
                        />
                    ) : resolvedUrl ? (
                        <img
                            key={photo.id}
                            src={resolvedUrl}
                            alt={photo.original_name}
                            className={`${styles.photo} ${zoom > 1 ? styles.photoZoomed : ''} ${isPanning ? styles.photoDragging : ''}`}
                            style={{
                                transform: `translate3d(${pan.x}px, ${pan.y}px, 0) scale(${zoom})`,
                                opacity: mediaLoading ? 0 : 1,
                            }}
                            draggable={false}
                            onLoad={() => setMediaLoading(false)}
                            onError={() => {
                                setMediaLoading(false);
                                setMediaError('Failed to load image');
                            }}
                            onDoubleClick={handleDoubleClick}
                            onPointerDown={handlePointerDown}
                            onPointerMove={handlePointerMove}
                            onPointerUp={handlePointerUp}
                            onPointerCancel={handlePointerUp}
                        />
                    ) : null}

                    {hasNext && (
                        <button
                            type="button"
                            className={`${styles.navBtn} ${styles.navNext}`}
                            onClick={(e) => {
                                e.stopPropagation();
                                goNext();
                            }}
                            title="Next (→)"
                            aria-label="Next item"
                        >
                            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                <polyline points="9 18 15 12 9 6" />
                            </svg>
                        </button>
                    )}
                </div>

                {infoOpen && (
                    <aside id={infoDrawerId} className={styles.infoDrawer} aria-label="EXIF and details">
                        <div className={styles.infoHeader}>
                            <h3>EXIF &amp; Details</h3>
                            <button
                                type="button"
                                className={styles.infoCloseBtn}
                                onClick={() => setInfoOpen(false)}
                                aria-label="Close details"
                            >
                                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
                                    <line x1="18" y1="6" x2="6" y2="18" />
                                    <line x1="6" y1="6" x2="18" y2="18" />
                                </svg>
                            </button>
                        </div>

                        <dl className={styles.infoList}>
                            <div className={styles.infoRow}>
                                <dt>Filename</dt>
                                <dd>{photo.original_name}</dd>
                            </div>

                            {photo.taken_at && (
                                <div className={styles.infoRow}>
                                    <dt>Date Taken</dt>
                                    <dd>{new Date(photo.taken_at).toLocaleString()}</dd>
                                </div>
                            )}

                            {cameraLabel && (
                                <div className={styles.infoRow}>
                                    <dt>Camera</dt>
                                    <dd>{cameraLabel}</dd>
                                </div>
                            )}

                            {hasDimensions && (
                                <div className={styles.infoRow}>
                                    <dt>Dimensions</dt>
                                    <dd className={styles.mono}>
                                        {photo.media_width} × {photo.media_height} px
                                    </dd>
                                </div>
                            )}

                            {hasGPS && (
                                <div className={styles.infoRow}>
                                    <dt>GPS Coordinates</dt>
                                    <dd className={styles.copyValueRow}>
                                        <span className={styles.mono}>{gpsString}</span>
                                        <button
                                            type="button"
                                            className={styles.copyInlineBtn}
                                            onClick={() => void copyValue(gpsString, 'gps')}
                                        >
                                            {copiedField === 'gps' ? 'Copied' : 'Copy'}
                                        </button>
                                    </dd>
                                </div>
                            )}

                            <div className={styles.infoRow}>
                                <dt>Size</dt>
                                <dd className={styles.sizeBadgeRow}>
                                    <span>{fileService.formatFileSize(photo.size)}</span>
                                    {photo.is_compressed && (
                                        <span className={styles.compressedBadge}>ZSTD</span>
                                    )}
                                </dd>
                            </div>

                            <div className={styles.infoRow}>
                                <dt>MIME Type</dt>
                                <dd>{photo.mime_type || 'Unknown'}</dd>
                            </div>

                            <div className={styles.infoRow}>
                                <dt>Folder Path</dt>
                                <dd className={styles.mono}>{photo.virtual_path || '/'}</dd>
                            </div>

                            <div className={styles.infoRow}>
                                <dt>Uploaded</dt>
                                <dd>{new Date(photo.created_at).toLocaleString()}</dd>
                            </div>

                            <div className={styles.infoRow}>
                                <dt>SHA-256</dt>
                                <dd className={styles.copyValueRow}>
                                    <span className={styles.mono} title={photo.sha256}>
                                        {photo.sha256 ? `${photo.sha256.slice(0, 16)}…` : '—'}
                                    </span>
                                    {photo.sha256 && (
                                        <button
                                            type="button"
                                            className={styles.copyInlineBtn}
                                            onClick={() => void copyValue(photo.sha256, 'sha256')}
                                        >
                                            {copiedField === 'sha256' ? 'Copied' : 'Copy'}
                                        </button>
                                    )}
                                </dd>
                            </div>

                            <div className={styles.infoRow}>
                                <dt>Storage Backend</dt>
                                <dd className={styles.backendTag}>
                                    {(photo.storage_backend || 'local').toUpperCase()}
                                </dd>
                            </div>
                        </dl>

                        <div className={styles.shortcutsHint}>
                            <span>←/→ Navigate</span>
                            <span>S Star</span>
                            <span>L Share</span>
                            <span>I EXIF</span>
                            {onDelete && <span>Del Trash</span>}
                            {!isVideo && <span>+/- / 0 Zoom</span>}
                            <span>Esc Close</span>
                        </div>
                    </aside>
                )}
            </div>
        </div>
    );
}
