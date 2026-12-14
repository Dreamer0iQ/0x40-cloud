import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react';
import type { FileMetadata } from '../../types/file';
import { fileService } from '../../services/fileService';
import { getMaxPreviewBytes, isStreamableFile } from '../../utils/previewSafety';
import styles from './recommendations.module.scss';
import FileContextMenu from '../fileContextMenu/fileContextMenu';
import DataPulseLoader from '../Logo/DataPulseLoader';
import { useConfirm } from '../../contexts/confirmContext';
import { useToast } from '../../contexts/useToast';
import {
    emitStorageChanged,
    getLastStorageChangeTimestamp,
    onStorageChanged,
} from '../../utils/storageEvents';

const FilePreview = lazy(() => import('../filePreview/filePreview'));
const PQDecryptModal = lazy(() => import('../pqDecryptModal/PQDecryptModal'));

const STORAGE_EVENT_DEDUPE_MS = 150;

interface RecommendationsProps {
    title?: string;
    refreshTrigger?: number;
    limit?: number;
    type?: 'recent' | 'suggested' | 'images';
}

interface FileThumbnailProps {
    file: FileMetadata;
    getFileIcon: (extension: string) => React.ReactNode;
}

const IMAGE_THUMB_EXTS = new Set(['jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'bmp', 'avif']);

const FileThumbnail = ({ file, getFileIcon }: FileThumbnailProps) => {
    const [thumbFailed, setThumbFailed] = useState(false);

    useEffect(() => {
        setThumbFailed(false);
    }, [file.id, file.has_thumbnail]);

    const ext = file.original_name.split('.').pop()?.toLowerCase() || '';
    const isWebImage = IMAGE_THUMB_EXTS.has(ext) || file.mime_type.startsWith('image/');

    const src = file.is_e2ee
        ? null
        : file.has_thumbnail
            ? fileService.getThumbnailUrl(file.id)
            : isWebImage && file.size <= 10 * 1024 * 1024
                ? fileService.getStreamUrl(file.id)
                : null;

    if (src && !thumbFailed) {
        return (
            <div className={styles.iconWrapper} style={{ padding: 0, overflow: 'hidden' }}>
                <img
                    src={src}
                    alt={file.original_name}
                    loading="lazy"
                    className={styles.thumbnailImage}
                    onError={() => setThumbFailed(true)}
                />
            </div>
        );
    }

    const getFileExtension = (filename: string): string => {
        const e = filename.split('.').pop();
        return e ? e.toUpperCase() : 'FILE';
    };

    return getFileIcon(getFileExtension(file.original_name));
};

export default function Recommendations({ title = "Recent files", refreshTrigger, limit = 5, type = 'recent' }: RecommendationsProps) {
    const [files, setFiles] = useState<FileMetadata[]>([]);
    const [loading, setLoading] = useState(true);
    const [activeMenuFileId, setActiveMenuFileId] = useState<string | null>(null);
    const [renamingFileId, setRenamingFileId] = useState<string | null>(null);
    const [newFileName, setNewFileName] = useState('');
    const [previewFile, setPreviewFile] = useState<FileMetadata | null>(null);
    const [decryptFile, setDecryptFile] = useState<FileMetadata | null>(null);

    const mountedRef = useRef(true);
    const abortControllerRef = useRef<AbortController | null>(null);
    const prevRefreshTriggerRef = useRef(refreshTrigger);

    const confirm = useConfirm();
    const { addToast } = useToast();

    const loadRecentFiles = useCallback(async () => {
        abortControllerRef.current?.abort();
        const controller = new AbortController();
        abortControllerRef.current = controller;

        try {
            setLoading(true);
            let loadedFiles: FileMetadata[] = [];
            if (type === 'suggested') {
                loadedFiles = await fileService.getSuggestedFiles(limit, controller.signal);
            } else if (type === 'images') {
                loadedFiles = await fileService.getImages(limit, controller.signal);
            } else {
                loadedFiles = await fileService.getRecentFiles(limit, controller.signal);
            }
            if (!mountedRef.current || controller.signal.aborted) return;
            setFiles(loadedFiles);
        } catch (error) {
            if (!mountedRef.current || controller.signal.aborted || fileService.isAbortError(error)) {
                return;
            }
            console.error('Failed to load files:', error);
        } finally {
            if (abortControllerRef.current === controller) {
                abortControllerRef.current = null;
            }
            if (mountedRef.current && !controller.signal.aborted) {
                setLoading(false);
            }
        }
    }, [limit, type]);

    useEffect(() => {
        mountedRef.current = true;
        void loadRecentFiles();
        const unsubscribe = onStorageChanged(() => {
            void loadRecentFiles();
        });
        return () => {
            mountedRef.current = false;
            abortControllerRef.current?.abort();
            abortControllerRef.current = null;
            unsubscribe();
        };
    }, [loadRecentFiles]);

    useEffect(() => {
        if (prevRefreshTriggerRef.current === refreshTrigger) {
            return;
        }
        prevRefreshTriggerRef.current = refreshTrigger;
        if (Date.now() - getLastStorageChangeTimestamp() < STORAGE_EVENT_DEDUPE_MS) {
            return;
        }
        void loadRecentFiles();
    }, [refreshTrigger, loadRecentFiles]);

    const getTimeAgo = (dateString: string): string => {
        const date = new Date(dateString);
        const now = new Date();
        const diffMs = now.getTime() - date.getTime();
        const diffMins = Math.floor(diffMs / 60000);
        const diffHours = Math.floor(diffMs / 3600000);
        const diffDays = Math.floor(diffMs / 86400000);

        if (diffMins < 1) return 'Just now';
        if (diffMins < 60) return `${diffMins}m ago`;
        if (diffHours < 24) return `${diffHours}h ago`;
        if (diffDays === 1) return '1d ago';
        if (diffDays < 7) return `${diffDays}d ago`;
        return date.toLocaleDateString();
    };

    const handleDownload = async (file: FileMetadata) => {
        try {
            const downloadName =
                file.is_e2ee && !file.original_name.endsWith('.0x40enc')
                    ? `${file.original_name}.0x40enc`
                    : file.original_name;
            await fileService.downloadFile(file.id, downloadName);
        } catch (error) {
            console.error('Failed to download file:', error);
            addToast('Failed to download file', 'error');
        }
        handleMenuClose();
    };

    const handlePreview = async (file: FileMetadata) => {
        if (file.is_e2ee) {
            setDecryptFile(file);
            return;
        }
        const maxPreviewBytes = getMaxPreviewBytes(file.original_name, file.mime_type);
        if (!isStreamableFile(file.original_name, file.mime_type) && file.size > maxPreviewBytes) {
            const shouldDownload = await confirm({
                title: 'Large document preview',
                message: `File is large for inline document preview (${fileService.formatFileSize(file.size)}, limit ${fileService.formatFileSize(maxPreviewBytes)}). Download "${file.original_name}" instead?`,
                confirmLabel: 'Download',
            });
            if (shouldDownload) {
                void handleDownload(file);
            }
            return;
        }
        setPreviewFile(file);
    };

    const handleMenuOpen = (e: React.MouseEvent, fileId: string) => {
        e.stopPropagation();
        setActiveMenuFileId(fileId);
    };

    const handleMenuClose = () => {
        setActiveMenuFileId(null);
    };

    const handleRename = () => {
        if (activeMenuFileId) {
            const file = files.find(f => f.id === activeMenuFileId);
            if (file) {
                setNewFileName(file.original_name);
                setRenamingFileId(activeMenuFileId);
            }
        }
        handleMenuClose();
    };

    const handleDelete = async () => {
        const targetId = activeMenuFileId;
        const targetFile = files.find(f => f.id === targetId);
        handleMenuClose();

        if (!targetId) return;

        const confirmed = await confirm({
            title: 'Move to Trash',
            message: targetFile
                ? `Move "${targetFile.original_name}" to Trash? You can restore it anytime from Deleted.`
                : 'Are you sure you want to move this file to Trash?',
            confirmLabel: 'Move to Trash',
            danger: true,
        });
        if (!confirmed) return;

        try {
            await fileService.deleteFile(targetId);
            emitStorageChanged();
            addToast(
                targetFile ? `Moved "${targetFile.original_name}" to Trash` : 'Moved to Trash',
                'info',
                {
                    duration: 6000,
                    action: {
                        label: 'Undo',
                        onClick: async () => {
                            try {
                                await fileService.restoreFile(targetId);
                                emitStorageChanged();
                                addToast(
                                    targetFile ? `Restored "${targetFile.original_name}"` : 'Restored file',
                                    'success'
                                );
                            } catch (restoreErr) {
                                console.error('Failed to restore file:', restoreErr);
                                addToast('Failed to restore file', 'error');
                            }
                        },
                    },
                }
            );
        } catch (error) {
            console.error('Failed to delete file:', error);
            addToast('Failed to delete file', 'error');
        }
    };

    const handleRenameSubmit = async (fileId: string) => {
        if (!newFileName.trim()) {
            setRenamingFileId(null);
            return;
        }

        try {
            await fileService.renameFile(fileId, newFileName.trim());
            setRenamingFileId(null);
            addToast('File renamed', 'success');
            emitStorageChanged();
        } catch (error) {
            console.error('Failed to rename file:', error);
            addToast('Failed to rename file', 'error');
            setRenamingFileId(null);
        }
    };

    const handleRenameCancel = () => {
        setRenamingFileId(null);
        setNewFileName('');
    };

    const getFileIcon = (extension: string, isE2ee?: boolean) => {
        const ext = extension.toUpperCase();

        if (isE2ee) {
            return (
                <div className={styles.iconWrapper}>
                    <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                        <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                        <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                    </svg>
                    <span className={styles.fileExtension}>E2EE</span>
                </div>
            );
        }

        switch (ext) {
            case 'MP3':
            case 'WAV':
            case 'FLAC':
            case 'OGG':
            case 'M4A':
            case 'AAC':
            case 'OPUS':
                return (
                    <div className={styles.iconWrapper}>
                        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                            <path d="M9 18V5l12-2v13" />
                            <circle cx="6" cy="18" r="3" />
                            <circle cx="18" cy="16" r="3" />
                        </svg>
                        <span className={styles.fileExtension}>{ext}</span>
                    </div>
                );
            case 'MP4':
            case 'WEBM':
            case 'MOV':
            case 'MKV':
            case 'AVI':
                return (
                    <div className={styles.iconWrapper}>
                        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                            <polygon points="5 3 19 12 5 21 5 3" />
                        </svg>
                        <span className={styles.fileExtension}>{ext}</span>
                    </div>
                );
            default:
                return (
                    <div className={styles.iconWrapper}>
                        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                            <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
                            <polyline points="14 2 14 8 20 8" />
                            <line x1="8" y1="13" x2="16" y2="13" />
                            <line x1="8" y1="17" x2="13" y2="17" />
                        </svg>
                        <span className={styles.fileExtension}>{ext}</span>
                    </div>
                );
        }
    };

    if (!loading && files.length === 0) {
        if (type === 'suggested') return null;

        return (
            <div className={styles.fileList}>
                <div className={styles.empty}>
                    <svg width="44" height="44" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                        <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
                        <polyline points="14 2 14 8 20 8" />
                    </svg>
                    <p>No files uploaded yet</p>
                    <span>Upload your first file using the Upload button above</span>
                </div>
            </div>
        );
    }

    return (
        <section className={styles.recommendations}>
            <div className={styles.header}>
                <h3>{title}</h3>
            </div>

            {loading ? (
                <div className={styles.loading}>
                    <DataPulseLoader width={48} height={48} />
                </div>
            ) : (
                <div className={styles.filesList}>
                    {files.map((file) => {
                        const isRenaming = renamingFileId === file.id;
                        const isMenuOpen = activeMenuFileId === file.id;

                        return (
                            <div
                                key={file.id}
                                className={styles.fileCard}
                            >
                                <button
                                    type="button"
                                    className={styles.cardTrigger}
                                    onClick={() => {
                                        if (isRenaming) return;
                                        void handlePreview(file);
                                    }}
                                    aria-label={isRenaming ? `Preview ${file.original_name}` : undefined}
                                >
                                    <div className={styles.fileIconContainer}>
                                        <FileThumbnail file={file} getFileIcon={(ext) => getFileIcon(ext, file.is_e2ee)} />
                                    </div>
                                    {!isRenaming && (
                                        <div className={styles.fileInfo}>
                                            <div className={styles.fileDetails}>
                                                <div className={styles.fileName} title={file.original_name}>
                                                    {file.original_name}
                                                </div>
                                                <div className={styles.fileMetaRow}>
                                                    <span className={styles.fileSize}>{fileService.formatFileSize(file.size)}</span>
                                                    <span className={styles.metaDot}>·</span>
                                                    <span className={styles.fileTime}>{getTimeAgo(file.created_at)}</span>
                                                </div>
                                            </div>
                                        </div>
                                    )}
                                </button>

                                {isRenaming && (
                                    <div className={styles.fileInfo}>
                                        <div className={styles.fileDetails}>
                                            <input
                                                type="text"
                                                aria-label="Rename file"
                                                className={styles.renameInput}
                                                value={newFileName}
                                                onChange={(e) => setNewFileName(e.target.value)}
                                                onBlur={() => void handleRenameSubmit(file.id)}
                                                onClick={(e) => e.stopPropagation()}
                                                onKeyDown={(e) => {
                                                    if (e.key === 'Enter') void handleRenameSubmit(file.id);
                                                    if (e.key === 'Escape') handleRenameCancel();
                                                }}
                                                autoFocus
                                            />
                                            <div className={styles.fileMetaRow}>
                                                <span className={styles.fileSize}>{fileService.formatFileSize(file.size)}</span>
                                                <span className={styles.metaDot}>·</span>
                                                <span className={styles.fileTime}>{getTimeAgo(file.created_at)}</span>
                                            </div>
                                        </div>
                                    </div>
                                )}

                                <button
                                    type="button"
                                    className={`${styles.moreButton} ${isMenuOpen ? styles.moreButtonOpen : ''}`}
                                    onClick={(e) => handleMenuOpen(e, file.id)}
                                    aria-label={`More options for ${file.original_name}`}
                                    aria-haspopup="menu"
                                    aria-expanded={isMenuOpen}
                                >
                                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
                                        <circle cx="12" cy="5" r="2" fill="currentColor" />
                                        <circle cx="12" cy="12" r="2" fill="currentColor" />
                                        <circle cx="12" cy="19" r="2" fill="currentColor" />
                                    </svg>
                                </button>

                                <FileContextMenu
                                    isOpen={isMenuOpen}
                                    onClose={handleMenuClose}
                                    onRename={handleRename}
                                    onDelete={handleDelete}
                                    onDownload={() => handleDownload(file)}
                                />
                            </div>
                        );
                    })}
                </div>
            )}
            <Suspense fallback={null}>
                {previewFile && (
                    <FilePreview
                        file={previewFile}
                        onClose={() => setPreviewFile(null)}
                    />
                )}
                {decryptFile && (
                    <PQDecryptModal
                        file={decryptFile}
                        onClose={() => setDecryptFile(null)}
                    />
                )}
            </Suspense>
        </section>
    );
}