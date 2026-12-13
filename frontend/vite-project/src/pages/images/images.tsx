import { useEffect, useState, useRef, useMemo, useCallback } from 'react';
import { authService } from '../../services/authService';
import { fileService } from '../../services/fileService';
import type { FileMetadata } from '../../types/file';
import styles from './images.module.scss';
import ToolBar from '../../elements/toolBar/toolbar';
import SearchBar from '../../elements/searchBar/searchbar';
import ManageFiles, { type ManageFilesHandle } from '../../elements/manageFiles/manageFiles';
import FullPageLoader from '../../elements/FullPageLoader/FullPageLoader';
import DataPulseLoader from '../../elements/Logo/DataPulseLoader';
import PhotoLightbox from '../../elements/photoLightbox/PhotoLightbox';
import ShareModal from '../../elements/shareModal/ShareModal';
import { useToast } from '../../contexts/toastContext';
import { useClipboardUpload } from '../../hooks/useClipboardUpload';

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
    onOpen: () => void;
    onToggleStar: (e: React.MouseEvent) => void;
}

function PhotoTile({ file, onOpen, onToggleStar }: PhotoTileProps) {
    const useThumbFirst = !!file.has_thumbnail && !isSvgImage(file);
    const heicWithoutThumb = isHeicImage(file) && !file.has_thumbnail;

    const [fallbackStage, setFallbackStage] = useState<'thumb' | 'stream' | 'failed'>(
        heicWithoutThumb ? 'failed' : useThumbFirst ? 'thumb' : 'stream'
    );

    useEffect(() => {
        setFallbackStage(heicWithoutThumb ? 'failed' : useThumbFirst ? 'thumb' : 'stream');
    }, [file.id, file.has_thumbnail, heicWithoutThumb, useThumbFirst]);

    const imgSrc =
        fallbackStage === 'thumb'
            ? fileService.getThumbnailUrl(file.id)
            : fallbackStage === 'stream'
                ? fileService.getStreamUrl(file.id)
                : null;

    const handleImageError = () => {
        if (fallbackStage === 'thumb' && !isHeicImage(file)) {
            setFallbackStage('stream');
        } else {
            setFallbackStage('failed');
        }
    };

    return (
        <div
            className={styles.photoTile}
            onClick={onOpen}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onOpen();
                }
            }}
        >
            {imgSrc ? (
                <img
                    src={imgSrc}
                    alt={file.original_name}
                    loading="lazy"
                    className={styles.tileImg}
                    onError={handleImageError}
                />
            ) : (
                <div className={styles.tileFallback}>
                    <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
                        <rect x="3" y="3" width="18" height="18" rx="2" ry="2" />
                        <circle cx="8.5" cy="8.5" r="1.5" />
                        <polyline points="21 15 16 10 5 21" />
                    </svg>
                    <span>{isHeicImage(file) ? 'HEIC' : 'IMG'}</span>
                </div>
            )}

            <button
                type="button"
                className={`${styles.starBtn} ${file.is_starred ? styles.starBtnActive : ''}`}
                onClick={onToggleStar}
                title={file.is_starred ? 'Remove from favorites' : 'Add to favorites'}
                aria-label={file.is_starred ? 'Remove from favorites' : 'Add to favorites'}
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
                >
                    <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
                </svg>
            </button>

            <div className={styles.tileOverlay}>
                <span className={styles.tileName} title={file.original_name}>
                    {file.original_name}
                </span>
            </div>
        </div>
    );
}

export default function Images() {
    const [loading, setLoading] = useState(true);
    const [photosLoading, setPhotosLoading] = useState(true);
    const [photos, setPhotos] = useState<FileMetadata[]>([]);
    const [refreshTrigger, setRefreshTrigger] = useState(0);
    const [isDragging, setIsDragging] = useState(false);
    const [lightboxIndex, setLightboxIndex] = useState<number | null>(null);
    const [sharePhoto, setSharePhoto] = useState<FileMetadata | null>(null);
    const dragCounterRef = useRef(0);
    const manageFilesRef = useRef<ManageFilesHandle | null>(null);
    const { addToast } = useToast();
    const pasteShortcut = isMacPlatform() ? '⌘V' : 'Ctrl+V';

    useEffect(() => {
        loadUser();
    }, []);

    const loadUser = async () => {
        try {
            await authService.getMe();
        } catch (error) {
            console.error('Failed to load user:', error);
            await authService.logout();
            window.location.href = '/login';
        } finally {
            setLoading(false);
        }
    };

    const loadImages = useCallback(async () => {
        try {
            setPhotosLoading(true);
            const data = await fileService.getImages(200);
            const sorted = [...data].sort(
                (a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime()
            );
            setPhotos(sorted);
        } catch (error) {
            console.error('Failed to load images:', error);
            addToast('Failed to load photos', 'error');
        } finally {
            setPhotosLoading(false);
        }
    }, [addToast]);

    useEffect(() => {
        if (!loading) {
            void loadImages();
        }
    }, [loading, refreshTrigger, loadImages]);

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
                setPhotos((prev) =>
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

    const monthGroups = useMemo<MonthGroup[]>(() => {
        const groups = new Map<string, MonthGroup>();
        photos.forEach((file, globalIndex) => {
            const d = new Date(file.created_at);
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
    }, [photos]);

    const handleDragEnter = (e: React.DragEvent) => {
        e.preventDefault();
        e.stopPropagation();
        if (loading) return;
        dragCounterRef.current++;
        if (e.dataTransfer.items && e.dataTransfer.items.length > 0) {
            setIsDragging(true);
        }
    };

    const handleDragLeave = (e: React.DragEvent) => {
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
        e.preventDefault();
        e.stopPropagation();
    };

    const handleDrop = (e: React.DragEvent) => {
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
                        <svg width="64" height="64" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
                            <path d="M7 10L12 15L17 10" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                            <path d="M12 15V3" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
                            <path d="M20 21H4" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
                        </svg>
                        <span>Drop files to upload</span>
                    </div>
                </div>
            )}

            <ToolBar>
                <SearchBar />
                <div className={styles.container}>
                    {loading ? (
                        <FullPageLoader />
                    ) : (
                        <>
                            <div className={styles.galleryHeader}>
                                <div className={styles.galleryTitleGroup}>
                                    <h1>Photos</h1>
                                    {!photosLoading && (
                                        <span className={styles.totalBadge}>
                                            {photos.length} {photos.length === 1 ? 'photo' : 'photos'}
                                        </span>
                                    )}
                                </div>
                            </div>

                            {photosLoading ? (
                                <div className={styles.loaderWrap}>
                                    <DataPulseLoader width={56} height={56} />
                                </div>
                            ) : photos.length === 0 ? (
                                <div className={styles.emptyState}>
                                    <svg width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round">
                                        <rect x="3" y="3" width="18" height="18" rx="2" ry="2" />
                                        <circle cx="8.5" cy="8.5" r="1.5" />
                                        <polyline points="21 15 16 10 5 21" />
                                    </svg>
                                    <p>No photos yet</p>
                                    <span>Upload images, drag &amp; drop here, or press {pasteShortcut} to paste a screenshot.</span>
                                </div>
                            ) : (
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
                                                        onOpen={() => setLightboxIndex(globalIndex)}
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
                            )}
                        </>
                    )}
                </div>
                <ManageFiles ref={manageFilesRef} onFileUploaded={handleFileUploaded} />
            </ToolBar>

            {lightboxIndex !== null && photos[lightboxIndex] && (
                <PhotoLightbox
                    photos={photos}
                    currentIndex={lightboxIndex}
                    onClose={() => setLightboxIndex(null)}
                    onNavigate={(idx) => setLightboxIndex(idx)}
                    onToggleStar={handleToggleStar}
                    onShare={(photo) => setSharePhoto(photo)}
                    shortcutsDisabled={!!sharePhoto}
                />
            )}

            <ShareModal
                isOpen={!!sharePhoto}
                onClose={() => setSharePhoto(null)}
                file={sharePhoto}
            />
        </div>
    );
}
