import { lazy, Suspense, useEffect, useId, useState, useRef, useMemo, useCallback, type KeyboardEvent as ReactKeyboardEvent } from 'react';
import { fileService } from '../../services/fileService';
import type { FileMetadata, MediaTimelineFilter } from '../../types/file';
import styles from './images.module.scss';
import ManageFiles, { type ManageFilesHandle } from '../../elements/manageFiles/manageFiles';
import DataPulseLoader from '../../elements/Logo/DataPulseLoader';
import { useToast } from '../../contexts/useToast';
import { useAuth } from '../../contexts/useAuth';
import { useClipboardUpload } from '../../hooks/useClipboardUpload';
import { isVideoMedia } from '../../utils/mediaUtils';
import { emitStorageChanged } from '../../utils/storageEvents';

const PhotoLightbox = lazy(() => import('../../elements/photoLightbox/PhotoLightbox'));
const ShareModal = lazy(() => import('../../elements/shareModal/ShareModal'));

const PAGE_LIMIT = 60;

const FILTER_OPTIONS: Array<{ key: MediaTimelineFilter; label: string }> = [
    { key: 'all', label: 'All' },
    { key: 'image', label: 'Photos' },
    { key: 'video', label: 'Videos' },
];

const isMacPlatform = (): boolean => {
    if (typeof navigator === 'undefined') return false;
    return /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent);
};

interface MonthGroup {
    key: string;
    label: string;
    items: Array<{ file: FileMetadata; globalIndex: number }>;
}

function isSvgImage(file: FileMetadata): boolean {
    const ext = file.original_name.split('.').pop()?.toLowerCase() || '';
    const mime = (file.mime_type || '').toLowerCase();
    return ext === 'svg' || mime === 'image/svg+xml';
}

function isHeicImage(file: FileMetadata): boolean {
    const ext = file.original_name.split('.').pop()?.toLowerCase() || '';
    const mime = (file.mime_type || '').toLowerCase();
    return ext === 'heic' || ext === 'heif' || mime === 'image/heic' || mime === 'image/heif';
}

interface PhotoTileProps {
    file: FileMetadata;
    selected: boolean;
    selectionMode: boolean;
    onOpen: () => void;
    onToggleSelect: (e: React.MouseEvent) => void;
    onToggleStar: (e: React.MouseEvent) => void;
}

function PhotoTile({
    file,
    selected,
    selectionMode,
    onOpen,
    onToggleSelect,
    onToggleStar,
}: PhotoTileProps) {
    const isVideo = isVideoMedia(file);
    const useThumbFirst = !!file.has_thumbnail && !isSvgImage(file);
    const noImageFallback = (isHeicImage(file) || isVideo) && !file.has_thumbnail;

    const [fallbackStage, setFallbackStage] = useState<'thumb' | 'stream' | 'failed'>(
        noImageFallback ? 'failed' : useThumbFirst ? 'thumb' : 'stream'
    );

    useEffect(() => {
        setFallbackStage(noImageFallback ? 'failed' : useThumbFirst ? 'thumb' : 'stream');
    }, [file.id, file.has_thumbnail, noImageFallback, useThumbFirst]);

    const imgSrc =
        fallbackStage === 'thumb'
            ? fileService.getThumbnailUrl(file.id)
            : fallbackStage === 'stream' && !isVideo
                ? fileService.getStreamUrl(file.id)
                : null;

    const handleImageError = () => {
        if (fallbackStage === 'thumb' && !isHeicImage(file) && !isVideo) {
            setFallbackStage('stream');
        } else {
            setFallbackStage('failed');
        }
    };

    const handleTileClick = (e: React.MouseEvent) => {
        if (selectionMode || e.metaKey || e.ctrlKey || e.shiftKey) {
            onToggleSelect(e);
            return;
        }
        onOpen();
    };

    return (
        <div
            className={`${styles.photoTile} ${selected ? styles.photoTileSelected : ''} ${selectionMode ? styles.selectionModeTile : ''}`}
        >
            <button
                type="button"
                className={styles.photoTileTrigger}
                onClick={handleTileClick}
                aria-label={
                    selectionMode
                        ? `${selected ? 'Deselect' : 'Select'} ${file.original_name}`
                        : `Open ${file.original_name}`
                }
            >
                {imgSrc ? (
                    <img
                        src={imgSrc}
                        alt={file.original_name}
                        loading="lazy"
                        className={styles.tileImg}
                        onError={handleImageError}
                    />
                ) : isVideo ? (
                    <div className={styles.videoFallback}>
                        <div className={styles.playCircle}>
                            <svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                                <polygon points="7 4 20 12 7 20 7 4" />
                            </svg>
                        </div>
                    </div>
                ) : (
                    <div className={styles.tileFallback}>
                        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                            <rect x="3" y="3" width="18" height="18" rx="2" ry="2" />
                            <circle cx="8.5" cy="8.5" r="1.5" />
                            <polyline points="21 15 16 10 5 21" />
                        </svg>
                        <span>{isHeicImage(file) ? 'HEIC' : 'IMG'}</span>
                    </div>
                )}

                {isVideo && imgSrc && (
                    <div className={styles.videoPlayOverlay} aria-hidden="true">
                        <div className={styles.playCircle}>
                            <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                                <polygon points="7 4 20 12 7 20 7 4" />
                            </svg>
                        </div>
                    </div>
                )}

                {isVideo && <span className={styles.videoBadge} aria-hidden="true">VIDEO</span>}

                <div className={styles.tileOverlay}>
                    <span className={styles.tileName} title={file.original_name}>
                        {file.original_name}
                    </span>
                </div>
            </button>

            <button
                type="button"
                className={`${styles.selectBtn} ${selected ? styles.selectBtnChecked : ''}`}
                onClick={onToggleSelect}
                title={selected ? 'Deselect' : 'Select'}
                aria-label={selected ? `Deselect ${file.original_name}` : `Select ${file.original_name}`}
                aria-pressed={selected}
            >
                {selected && (
                    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                        <polyline points="20 6 9 17 4 12" />
                    </svg>
                )}
            </button>

            <button
                type="button"
                className={`${styles.starBtn} ${file.is_starred ? styles.starBtnActive : ''}`}
                onClick={onToggleStar}
                title={file.is_starred ? 'Remove from favorites' : 'Add to favorites'}
                aria-label={file.is_starred ? `Remove ${file.original_name} from favorites` : `Add ${file.original_name} to favorites`}
                aria-pressed={Boolean(file.is_starred)}
            >
                <svg
                    width="15"
                    height="15"
                    viewBox="0 0 24 24"
                    fill={file.is_starred ? 'currentColor' : 'none'}
                    stroke="currentColor"
                    strokeWidth="2"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    aria-hidden="true"
                >
                    <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
                </svg>
            </button>
        </div>
    );
}

export default function Images() {
    const { loading } = useAuth();
    const [mediaLoading, setMediaLoading] = useState(true);
    const [loadingMore, setLoadingMore] = useState(false);
    const [filter, setFilter] = useState<MediaTimelineFilter>('all');
    const [items, setItems] = useState<FileMetadata[]>([]);
    const [nextCursor, setNextCursor] = useState<string | undefined>(undefined);
    const [hasMore, setHasMore] = useState(false);
    const [totalCount, setTotalCount] = useState<number | undefined>(undefined);

    const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
    const [batchBusy, setBatchBusy] = useState(false);
    const [refreshTrigger, setRefreshTrigger] = useState(0);
    const [isDragging, setIsDragging] = useState(false);
    const [lightboxIndex, setLightboxIndex] = useState<number | null>(null);
    const [sharePhoto, setSharePhoto] = useState<FileMetadata | null>(null);

    const dragCounterRef = useRef(0);
    const manageFilesRef = useRef<ManageFilesHandle | null>(null);
    const sentinelRef = useRef<HTMLDivElement | null>(null);
    const loadingMoreRef = useRef(false);
    const requestEpochRef = useRef(0);
    const filterTabsId = useId();
    const filterTabRefs = useRef<Record<MediaTimelineFilter, HTMLButtonElement | null>>({
        all: null,
        image: null,
        video: null,
    });

    const handleFilterTabKeyDown = (
        e: ReactKeyboardEvent<HTMLButtonElement>,
        current: MediaTimelineFilter
    ) => {
        const idx = FILTER_OPTIONS.findIndex((o) => o.key === current);
        let nextIdx = -1;
        if (e.key === 'ArrowRight') {
            nextIdx = (idx + 1) % FILTER_OPTIONS.length;
        } else if (e.key === 'ArrowLeft') {
            nextIdx = (idx - 1 + FILTER_OPTIONS.length) % FILTER_OPTIONS.length;
        } else if (e.key === 'Home') {
            nextIdx = 0;
        } else if (e.key === 'End') {
            nextIdx = FILTER_OPTIONS.length - 1;
        }
        if (nextIdx >= 0) {
            e.preventDefault();
            const nextKey = FILTER_OPTIONS[nextIdx].key;
            if (filter !== nextKey) {
                setLightboxIndex(null);
                setFilter(nextKey);
            }
            filterTabRefs.current[nextKey]?.focus();
        }
    };

    const { addToast } = useToast();
    const pasteShortcut = isMacPlatform() ? '⌘V' : 'Ctrl+V';

    const loadInitialTimeline = useCallback(async () => {
        const epoch = ++requestEpochRef.current;
        try {
            setMediaLoading(true);
            setSelectedIds(new Set());
            const res = await fileService.getMediaTimeline(filter, undefined, PAGE_LIMIT);
            if (epoch !== requestEpochRef.current) return;
            setItems(res.files);
            setNextCursor(res.next_cursor);
            setHasMore(res.has_more && Boolean(res.next_cursor));
            setTotalCount(res.total);
        } catch (error) {
            if (epoch !== requestEpochRef.current) return;
            console.error('Failed to load media timeline:', error);
            addToast('Failed to load media timeline', 'error');
        } finally {
            if (epoch === requestEpochRef.current) {
                setMediaLoading(false);
            }
        }
    }, [filter, addToast]);

    const loadMoreTimeline = useCallback(async () => {
        if (!hasMore || !nextCursor || loadingMoreRef.current) return;
        const epoch = requestEpochRef.current;
        loadingMoreRef.current = true;
        setLoadingMore(true);
        try {
            const res = await fileService.getMediaTimeline(filter, nextCursor, PAGE_LIMIT);
            if (epoch !== requestEpochRef.current) return;
            setItems((prev) => {
                const seen = new Set(prev.map((p) => p.id));
                const merged = [...prev];
                for (const file of res.files) {
                    if (!seen.has(file.id)) {
                        seen.add(file.id);
                        merged.push(file);
                    }
                }
                return merged;
            });
            setNextCursor(res.next_cursor);
            setHasMore(res.has_more && Boolean(res.next_cursor));
            if (typeof res.total === 'number') {
                setTotalCount(res.total);
            }
        } catch (error) {
            if (epoch !== requestEpochRef.current) return;
            console.error('Failed to load more media:', error);
            addToast('Failed to load more media', 'error');
        } finally {
            loadingMoreRef.current = false;
            if (epoch === requestEpochRef.current) {
                setLoadingMore(false);
            }
        }
    }, [filter, hasMore, nextCursor, addToast]);

    useEffect(() => {
        if (!loading) {
            void loadInitialTimeline();
        }
    }, [loading, refreshTrigger, loadInitialTimeline]);

    // IntersectionObserver infinite scroll
    useEffect(() => {
        const node = sentinelRef.current;
        if (!node || !hasMore || mediaLoading) return;
        const observer = new IntersectionObserver(
            (entries) => {
                if (entries[0]?.isIntersecting) {
                    void loadMoreTimeline();
                }
            },
            { rootMargin: '320px 0px' }
        );
        observer.observe(node);
        return () => observer.disconnect();
    }, [hasMore, mediaLoading, loadMoreTimeline]);

    // Clear selection on Escape when Lightbox isn't open
    useEffect(() => {
        if (selectedIds.size === 0 || lightboxIndex !== null) return;
        const onKeyDown = (e: KeyboardEvent) => {
            if (e.defaultPrevented) return;
            if (document.querySelector('[role="dialog"], [role="alertdialog"], [role="menu"]')) {
                return;
            }
            if (e.key === 'Escape') {
                e.preventDefault();
                setSelectedIds(new Set());
            }
        };
        window.addEventListener('keydown', onKeyDown);
        return () => window.removeEventListener('keydown', onKeyDown);
    }, [selectedIds.size, lightboxIndex]);

    const handleFileUploaded = useCallback(() => {
        setRefreshTrigger((prev) => prev + 1);
    }, []);

    useClipboardUpload({
        currentPath: '/',
        onUploaded: handleFileUploaded,
        enabled: !loading,
    });

    const handleToggleStar = useCallback(
        async (photo: FileMetadata) => {
            try {
                const res = await fileService.toggleStarred(photo.id);
                setItems((prev) =>
                    prev.map((item) =>
                        item.id === photo.id ? { ...item, is_starred: res.is_starred } : item
                    )
                );
            } catch (error) {
                console.error('Failed to toggle star:', error);
                addToast('Failed to update favorite status', 'error');
            }
        },
        [addToast]
    );

    const handleDeleteFromLightbox = useCallback(
        async (photo: FileMetadata) => {
            try {
                await fileService.deleteFile(photo.id);
                emitStorageChanged();
                setItems((prev) => {
                    const idx = prev.findIndex((p) => p.id === photo.id);
                    const next = prev.filter((p) => p.id !== photo.id);
                    if (next.length === 0) {
                        setLightboxIndex(null);
                    } else if (idx >= 0) {
                        setLightboxIndex(Math.min(idx, next.length - 1));
                    }
                    return next;
                });
                setSelectedIds((prev) => {
                    if (!prev.has(photo.id)) return prev;
                    const cp = new Set(prev);
                    cp.delete(photo.id);
                    return cp;
                });
                setTotalCount((prev) => (typeof prev === 'number' ? Math.max(0, prev - 1) : prev));

                addToast(`Moved "${photo.original_name}" to trash`, 'info', {
                    duration: 6000,
                    action: {
                        label: 'Undo',
                        onClick: async () => {
                            try {
                                await fileService.restoreFile(photo.id);
                                emitStorageChanged();
                                addToast(`Restored "${photo.original_name}"`, 'success');
                                setRefreshTrigger((v) => v + 1);
                            } catch {
                                addToast('Failed to restore file', 'error');
                            }
                        },
                    },
                });
            } catch (error) {
                console.error('Failed to delete media:', error);
                addToast('Failed to move file to trash', 'error');
            }
        },
        [addToast]
    );

    const handleToggleSelect = useCallback((id: string) => {
        setSelectedIds((prev) => {
            const next = new Set(prev);
            if (next.has(id)) {
                next.delete(id);
            } else {
                next.add(id);
            }
            return next;
        });
    }, []);

    const selectedItems = useMemo(
        () => items.filter((item) => selectedIds.has(item.id)),
        [items, selectedIds]
    );

    const allSelectedStarred =
        selectedItems.length > 0 && selectedItems.every((item) => Boolean(item.is_starred));

    const handleBatchStar = async () => {
        if (selectedItems.length === 0 || batchBusy) return;
        const targetStar = !allSelectedStarred;
        const toToggle = selectedItems.filter((item) => Boolean(item.is_starred) !== targetStar);
        if (toToggle.length === 0) return;

        setBatchBusy(true);
        try {
            const results = await Promise.all(
                toToggle.map(async (item) => {
                    const res = await fileService.toggleStarred(item.id);
                    return { id: item.id, is_starred: res.is_starred };
                })
            );
            const resultMap = new Map(results.map((r) => [r.id, r.is_starred]));
            setItems((prev) =>
                prev.map((item) =>
                    resultMap.has(item.id)
                        ? { ...item, is_starred: resultMap.get(item.id) }
                        : item
                )
            );
            addToast(
                targetStar
                    ? `Starred ${toToggle.length} item${toToggle.length === 1 ? '' : 's'}`
                    : `Unstarred ${toToggle.length} item${toToggle.length === 1 ? '' : 's'}`,
                'success'
            );
        } catch (error) {
            console.error('Batch star failed:', error);
            addToast('Failed to update favorites', 'error');
        } finally {
            setBatchBusy(false);
        }
    };

    const handleBatchDownload = async () => {
        const ids = Array.from(selectedIds);
        if (ids.length === 0 || batchBusy) return;
        setBatchBusy(true);
        try {
            await fileService.batchDownload(ids);
            addToast(`Downloading ${ids.length} item${ids.length === 1 ? '' : 's'} as ZIP`, 'success');
        } catch (error) {
            console.error('Batch download failed:', error);
            addToast('Failed to download selected items', 'error');
        } finally {
            setBatchBusy(false);
        }
    };

    const handleBatchDelete = async () => {
        const ids = Array.from(selectedIds);
        if (ids.length === 0 || batchBusy) return;
        setBatchBusy(true);
        try {
            await fileService.batchAction('delete', ids);
            emitStorageChanged();
            const idSet = new Set(ids);
            setItems((prev) => prev.filter((item) => !idSet.has(item.id)));
            setSelectedIds(new Set());
            setTotalCount((prev) =>
                typeof prev === 'number' ? Math.max(0, prev - ids.length) : prev
            );
            addToast(
                `Moved ${ids.length} item${ids.length === 1 ? '' : 's'} to trash`,
                'info',
                {
                    duration: 6000,
                    action: {
                        label: 'Undo',
                        onClick: async () => {
                            try {
                                await fileService.batchAction('restore', ids);
                                emitStorageChanged();
                                addToast(`Restored ${ids.length} item${ids.length === 1 ? '' : 's'}`, 'success');
                                setRefreshTrigger((v) => v + 1);
                            } catch {
                                addToast('Failed to restore items', 'error');
                            }
                        },
                    },
                }
            );
        } catch (error) {
            console.error('Batch delete failed:', error);
            addToast('Failed to move selected items to trash', 'error');
        } finally {
            setBatchBusy(false);
        }
    };

    const monthGroups = useMemo<MonthGroup[]>(() => {
        const groups = new Map<string, MonthGroup>();
        items.forEach((file, globalIndex) => {
            const d = new Date(file.taken_at || file.created_at);
            const isValidDate = !Number.isNaN(d.getTime());
            const key = isValidDate
                ? `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`
                : 'unknown';
            const label = isValidDate
                ? d.toLocaleDateString('en-US', { month: 'long', year: 'numeric' })
                : 'Unknown Date';

            let group = groups.get(key);
            if (!group) {
                group = { key, label, items: [] };
                groups.set(key, group);
            }
            group.items.push({ file, globalIndex });
        });
        return Array.from(groups.values());
    }, [items]);

    const hasOpenDialog = () =>
        typeof document !== 'undefined' &&
        Boolean(document.querySelector('[role="dialog"], [role="alertdialog"]'));

    const handleDragEnter = (e: React.DragEvent) => {
        if (hasOpenDialog()) return;
        e.preventDefault();
        e.stopPropagation();
        if (loading) return;
        dragCounterRef.current++;
        if (e.dataTransfer.items && e.dataTransfer.items.length > 0) {
            setIsDragging(true);
        }
    };

    const handleDragLeave = (e: React.DragEvent) => {
        if (hasOpenDialog()) {
            dragCounterRef.current = 0;
            setIsDragging(false);
            return;
        }
        e.preventDefault();
        e.stopPropagation();
        if (loading) return;
        dragCounterRef.current--;
        if (dragCounterRef.current <= 0) {
            dragCounterRef.current = 0;
            setIsDragging(false);
        }
    };

    const handleDragOver = (e: React.DragEvent) => {
        if (hasOpenDialog()) return;
        e.preventDefault();
        e.stopPropagation();
    };

    const handleDrop = (e: React.DragEvent) => {
        if (hasOpenDialog()) {
            setIsDragging(false);
            dragCounterRef.current = 0;
            return;
        }
        e.preventDefault();
        e.stopPropagation();
        setIsDragging(false);
        dragCounterRef.current = 0;

        if (loading) return;

        if (manageFilesRef.current?.handleDroppedDataTransfer) {
            manageFilesRef.current.handleDroppedDataTransfer(e.dataTransfer);
        } else if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
            manageFilesRef.current?.handleDroppedFiles?.(e.dataTransfer.files);
        }
    };

    const displayCount = typeof totalCount === 'number' ? totalCount : items.length;
    const itemNoun =
        filter === 'video'
            ? displayCount === 1
                ? 'video'
                : 'videos'
            : filter === 'image'
              ? displayCount === 1
                  ? 'photo'
                  : 'photos'
              : displayCount === 1
                ? 'item'
                : 'items';

    return (
        <div
            className={styles.dashboardWrapper}
            onDragEnter={handleDragEnter}
            onDragOver={handleDragOver}
            onDragLeave={handleDragLeave}
            onDrop={handleDrop}
        >
            {isDragging && (
                <div className={styles.dropOverlay}>
                    <div className={styles.dropMessage}>
                        <svg width="64" height="64" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
                            <path d="M7 10L12 15L17 10" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                            <path d="M12 15V3" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
                            <path d="M20 21H4" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
                        </svg>
                        <span>Drop files to upload</span>
                    </div>
                </div>
            )}

            <div className={styles.container}>
                <div className={styles.galleryHeader}>
                    <div className={styles.galleryTitleGroup}>
                        <h1>Photos &amp; Videos</h1>
                        {!mediaLoading && (
                            <span className={styles.totalBadge}>
                                {displayCount} {itemNoun}
                            </span>
                        )}
                    </div>

                    <div className={styles.segmentedControl} role="tablist" aria-label="Media type filter">
                        {FILTER_OPTIONS.map((opt) => {
                            const isActive = filter === opt.key;
                            return (
                                <button
                                    key={opt.key}
                                    ref={(el) => {
                                        filterTabRefs.current[opt.key] = el;
                                    }}
                                    id={`${filterTabsId}-tab-${opt.key}`}
                                    type="button"
                                    role="tab"
                                    aria-selected={isActive}
                                    aria-controls={`${filterTabsId}-panel-${opt.key}`}
                                    tabIndex={isActive ? 0 : -1}
                                    className={`${styles.segmentBtn} ${isActive ? styles.segmentActive : ''}`}
                                    onClick={() => {
                                        if (filter !== opt.key) {
                                            setLightboxIndex(null);
                                            setFilter(opt.key);
                                        }
                                    }}
                                    onKeyDown={(e) => handleFilterTabKeyDown(e, opt.key)}
                                >
                                    {opt.label}
                                </button>
                            );
                        })}
                    </div>
                </div>

                <div
                    id={`${filterTabsId}-panel-${filter}`}
                    role="tabpanel"
                    aria-labelledby={`${filterTabsId}-tab-${filter}`}
                >
                    {mediaLoading ? (
                        <div className={styles.loaderWrap}>
                            <DataPulseLoader width={56} height={56} />
                        </div>
                    ) : items.length === 0 ? (
                        <div className={styles.emptyState}>
                            <svg width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                <rect x="3" y="3" width="18" height="18" rx="2" ry="2" />
                                <circle cx="8.5" cy="8.5" r="1.5" />
                                <polyline points="21 15 16 10 5 21" />
                            </svg>
                            <p>
                                {filter === 'video'
                                    ? 'No videos yet'
                                    : filter === 'image'
                                      ? 'No photos yet'
                                      : 'No photos or videos yet'}
                            </p>
                            <span>
                                Upload images or videos, drag &amp; drop here, or press {pasteShortcut} to paste a screenshot.
                            </span>
                        </div>
                    ) : (
                        <>
                            <div className={styles.timeline}>
                                {monthGroups.map((group) => (
                                    <section key={group.key} className={styles.monthSection}>
                                        <div className={styles.monthHeader}>
                                            <h2>{group.label}</h2>
                                            <span className={styles.monthCount}>{group.items.length}</span>
                                        </div>
                                        <div className={styles.photoGrid}>
                                            {group.items.map(({ file, globalIndex }) => (
                                                <PhotoTile
                                                    key={file.id}
                                                    file={file}
                                                    selected={selectedIds.has(file.id)}
                                                    selectionMode={selectedIds.size > 0}
                                                    onOpen={() => setLightboxIndex(globalIndex)}
                                                    onToggleSelect={() => handleToggleSelect(file.id)}
                                                    onToggleStar={(e) => {
                                                        e.stopPropagation();
                                                        void handleToggleStar(file);
                                                    }}
                                                />
                                            ))}
                                        </div>
                                    </section>
                                ))}
                            </div>

                            {hasMore && (
                                <div ref={sentinelRef} className={styles.loadMoreWrap}>
                                    <button
                                        type="button"
                                        className={styles.loadMoreBtn}
                                        onClick={() => void loadMoreTimeline()}
                                        disabled={loadingMore}
                                    >
                                        {loadingMore ? 'Loading more…' : 'Load more'}
                                    </button>
                                </div>
                            )}
                        </>
                    )}
                </div>
            </div>
            <ManageFiles ref={manageFilesRef} onFileUploaded={handleFileUploaded} />

            {selectedIds.size > 0 && (
                <div className={styles.batchBar} role="region" aria-label="Selected media actions">
                    <span className={styles.batchCount}>
                        {selectedIds.size} selected
                    </span>
                    <span className={styles.batchDivider} aria-hidden="true" />
                    <button
                        type="button"
                        className={styles.batchActionBtn}
                        onClick={() => void handleBatchStar()}
                        disabled={batchBusy}
                    >
                        <svg width="14" height="14" viewBox="0 0 24 24" fill={allSelectedStarred ? 'currentColor' : 'none'} stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                            <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
                        </svg>
                        <span>{allSelectedStarred ? 'Unstar' : 'Star'}</span>
                    </button>
                    <button
                        type="button"
                        className={styles.batchActionBtn}
                        onClick={() => void handleBatchDownload()}
                        disabled={batchBusy}
                    >
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                            <polyline points="7 10 12 15 17 10" />
                            <line x1="12" y1="15" x2="12" y2="3" />
                        </svg>
                        <span>Download ZIP</span>
                    </button>
                    <button
                        type="button"
                        className={`${styles.batchActionBtn} ${styles.batchDangerBtn}`}
                        onClick={() => void handleBatchDelete()}
                        disabled={batchBusy}
                    >
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                            <polyline points="3 6 5 6 21 6" />
                            <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
                        </svg>
                        <span>Delete</span>
                    </button>
                    <span className={styles.batchDivider} aria-hidden="true" />
                    <button
                        type="button"
                        className={styles.batchClearBtn}
                        onClick={() => setSelectedIds(new Set())}
                        disabled={batchBusy}
                        aria-label="Clear selection"
                    >
                        Clear
                    </button>
                </div>
            )}

            <Suspense fallback={null}>
                {lightboxIndex !== null && items[lightboxIndex] && (
                    <PhotoLightbox
                        photos={items}
                        currentIndex={lightboxIndex}
                        onClose={() => setLightboxIndex(null)}
                        onNavigate={(idx) => setLightboxIndex(idx)}
                        onToggleStar={handleToggleStar}
                        onShare={(photo) => setSharePhoto(photo)}
                        onDelete={handleDeleteFromLightbox}
                        shortcutsDisabled={!!sharePhoto}
                    />
                )}

                {sharePhoto && (
                    <ShareModal
                        isOpen={true}
                        onClose={() => setSharePhoto(null)}
                        file={sharePhoto}
                    />
                )}
            </Suspense>
        </div>
    );
}
