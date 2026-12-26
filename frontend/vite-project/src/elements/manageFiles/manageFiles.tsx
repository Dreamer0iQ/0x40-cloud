import { useEffect, useRef, useState, forwardRef, useImperativeHandle } from 'react';
import { useLocation } from 'react-router-dom';
import styles from './manageFiles.module.scss';
import { fileService } from '../../services/fileService';
import { normalizePath } from '../../utils/pathUtils';
import { emitStorageChanged } from '../../utils/storageEvents';
import FolderNameModal from '../folderNameModal/folderNameModal';
import DataPulseLoader from '../Logo/DataPulseLoader';
import { useToast } from '../../contexts/useToast';

export interface ManageFilesHandle {
    handleDroppedFiles: (files: FileList) => void;
    handleDroppedDataTransfer: (dataTransfer: DataTransfer) => void;
}

interface ManageFilesProps {
    onFileUploaded?: () => void;
    currentPath?: string;
}

interface ActiveUploadItem {
    id: string;
    name: string;
    totalBytes: number;
    loadedBytes: number;
    percent: number;
    status: 'queued' | 'uploading' | 'done' | 'cancelled' | 'error';
    isChunked: boolean;
    error?: string;
}

interface QueuedUpload {
    file: File;
    virtualPath: string;
    folderName?: string;
    displayName: string;
}

interface EmptyFolderTarget {
    parentPath: string;
    name: string;
}

interface WebKitFileSystemEntry {
    isFile: boolean;
    isDirectory: boolean;
    name: string;
    fullPath: string;
}

interface WebKitFileSystemFileEntry extends WebKitFileSystemEntry {
    isFile: true;
    file: (success: (file: File) => void, error?: (err: DOMException) => void) => void;
}

interface WebKitFileSystemDirectoryReader {
    readEntries: (
        success: (entries: WebKitFileSystemEntry[]) => void,
        error?: (err: DOMException) => void
    ) => void;
}

interface WebKitFileSystemDirectoryEntry extends WebKitFileSystemEntry {
    isDirectory: true;
    createReader: () => WebKitFileSystemDirectoryReader;
}

type DataTransferItemWithEntry = Omit<DataTransferItem, 'webkitGetAsEntry'> & {
    webkitGetAsEntry?: () => WebKitFileSystemEntry | null;
};

const CHUNK_THRESHOLD_BYTES = 5 * 1024 * 1024;
const UPLOAD_CONCURRENCY = 3;

const isMacPlatform = (): boolean => {
    if (typeof navigator === 'undefined') return false;
    return /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent);
};

const readAllDirectoryEntries = async (
    reader: WebKitFileSystemDirectoryReader
): Promise<WebKitFileSystemEntry[]> => {
    const entries: WebKitFileSystemEntry[] = [];
    while (true) {
        const batch = await new Promise<WebKitFileSystemEntry[]>((resolve, reject) => {
            reader.readEntries(resolve, reject);
        });
        if (batch.length === 0) break;
        entries.push(...batch);
    }
    return entries;
};

const readFileFromEntry = (entry: WebKitFileSystemFileEntry): Promise<File> =>
    new Promise<File>((resolve, reject) => {
        entry.file(resolve, reject);
    });

const traverseEntries = async (
    entries: WebKitFileSystemEntry[],
    baseTargetPath: string
): Promise<{ queued: QueuedUpload[]; emptyDirs: EmptyFolderTarget[] }> => {
    const queued: QueuedUpload[] = [];
    const emptyDirs: EmptyFolderTarget[] = [];
    const normalizedBase = normalizePath(baseTargetPath || '/');

    const resolveDirPath = (relDir: string): string => {
        if (!relDir) return normalizedBase;
        return normalizePath(
            normalizedBase === '/' ? `/${relDir}/` : `${normalizedBase}${relDir}/`
        );
    };

    const walk = async (entry: WebKitFileSystemEntry, parentRelDir: string): Promise<void> => {
        if (entry.isFile) {
            try {
                const file = await readFileFromEntry(entry as WebKitFileSystemFileEntry);
                const topFolder = parentRelDir ? parentRelDir.split('/')[0] : undefined;
                queued.push({
                    file,
                    virtualPath: resolveDirPath(parentRelDir),
                    folderName: topFolder,
                    displayName: parentRelDir ? `${parentRelDir}/${file.name}` : file.name,
                });
            } catch (err) {
                console.error(`Failed to read dropped file entry "${entry.name}":`, err);
            }
            return;
        }

        if (entry.isDirectory) {
            const nextRelDir = parentRelDir ? `${parentRelDir}/${entry.name}` : entry.name;
            try {
                const children = await readAllDirectoryEntries(
                    (entry as WebKitFileSystemDirectoryEntry).createReader()
                );
                if (children.length === 0) {
                    emptyDirs.push({
                        parentPath: resolveDirPath(parentRelDir),
                        name: entry.name,
                    });
                    return;
                }
                for (const child of children) {
                    await walk(child, nextRelDir);
                }
            } catch (err) {
                console.error(`Failed to traverse dropped directory "${entry.name}":`, err);
            }
        }
    };

    for (const entry of entries) {
        await walk(entry, '');
    }

    return { queued, emptyDirs };
};

const ManageFiles = forwardRef<ManageFilesHandle, ManageFilesProps>(({ onFileUploaded, currentPath }, ref) => {
    const fileInputRef = useRef<HTMLInputElement>(null);
    const folderInputRef = useRef<HTMLInputElement>(null);
    const abortControllerRef = useRef<AbortController | null>(null);
    const clearTimerRef = useRef<number | null>(null);
    const mountedRef = useRef(true);
    const activeUploadRef = useRef(false);
    const traversingDropRef = useRef(false);

    useEffect(() => {
        mountedRef.current = true;
        return () => {
            mountedRef.current = false;
            activeUploadRef.current = false;
            traversingDropRef.current = false;
            abortControllerRef.current?.abort();
            abortControllerRef.current = null;
            if (clearTimerRef.current !== null) {
                window.clearTimeout(clearTimerRef.current);
                clearTimerRef.current = null;
            }
        };
    }, []);

    const [isUploading, setIsUploading] = useState(false);
    const [uploadItems, setUploadItems] = useState<ActiveUploadItem[]>([]);
    const [showFolderModal, setShowFolderModal] = useState(false);
    const [pendingFiles, setPendingFiles] = useState<File[]>([]);
    const [defaultFolderName, setDefaultFolderName] = useState('');
    const [isCreatingNewFolder, setIsCreatingNewFolder] = useState(false);

    const location = useLocation();
    const { addToast } = useToast();

    const isUploadInProgress = () =>
        isUploading || activeUploadRef.current || traversingDropRef.current;

    const notifyUploadInProgress = () => {
        addToast(
            'An upload is already in progress. Wait for it to finish before dropping more files.',
            'warning'
        );
    };

    const isStorageRoute = location.pathname.startsWith('/storage');
    const isTrashRoute = location.pathname.startsWith('/trash');
    const isFavouritesRoute = location.pathname.startsWith('/favourites');
    const canCreateFolder = isStorageRoute;
    const pasteShortcut = isMacPlatform() ? '⌘V' : 'Ctrl+V';

    const buildQueuedUploads = (
        fileArray: File[],
        isFolder: boolean,
        customFolderName?: string,
        targetPath?: string
    ): QueuedUpload[] => {
        const normalizedTarget = normalizePath(targetPath || '/');
        return fileArray.map((file) => {
            if (!isFolder) {
                return {
                    file,
                    virtualPath: normalizedTarget,
                    displayName: file.name,
                };
            }

            const folderName = customFolderName || 'Uploaded Folder';
            const relativePath =
                (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
            const pathParts = relativePath.split('/').filter(Boolean);
            pathParts.pop();
            if (pathParts.length > 0 && folderName) {
                pathParts[0] = folderName;
            }
            const relDir = pathParts.join('/');
            const virtualPath = relDir
                ? normalizePath(
                      normalizedTarget === '/' ? `/${relDir}/` : `${normalizedTarget}${relDir}/`
                  )
                : normalizedTarget;

            return {
                file,
                virtualPath,
                folderName,
                displayName: relDir ? `${relDir}/${file.name}` : file.name,
            };
        });
    };

    const uploadQueue = async (
        queue: QueuedUpload[],
        emptyDirs: EmptyFolderTarget[] = []
    ) => {
        if (queue.length === 0 && emptyDirs.length === 0) return;

        if (activeUploadRef.current) {
            notifyUploadInProgress();
            return;
        }
        activeUploadRef.current = true;

        if (clearTimerRef.current !== null) {
            window.clearTimeout(clearTimerRef.current);
            clearTimerRef.current = null;
        }

        const controller = new AbortController();
        abortControllerRef.current = controller;

        if (queue.length === 0 && emptyDirs.length > 0) {
            setIsUploading(true);
            try {
                let created = 0;
                for (const dir of emptyDirs) {
                    if (controller.signal.aborted) break;
                    await fileService.createFolder(dir.parentPath, dir.name);
                    created++;
                }
                if (created > 0) {
                    emitStorageChanged();
                    onFileUploaded?.();
                    addToast(
                        created === 1
                            ? `Folder "${emptyDirs[0].name}" created`
                            : `Created ${created} folders`,
                        'success'
                    );
                }
            } catch (error) {
                console.error('Folder creation error:', error);
                addToast('Failed to create dropped folder', 'error');
            } finally {
                activeUploadRef.current = false;
                if (mountedRef.current) {
                    setIsUploading(false);
                }
                abortControllerRef.current = null;
            }
            return;
        }

        const initialItems: ActiveUploadItem[] = queue.map((entry, idx) => ({
            id: `${Date.now()}-${idx}`,
            name: entry.displayName,
            totalBytes: entry.file.size,
            loadedBytes: 0,
            percent: 0,
            status: 'queued',
            isChunked: entry.file.size > CHUNK_THRESHOLD_BYTES,
        }));

        setUploadItems(initialItems);
        setIsUploading(true);

        let nextIndex = 0;
        let uploadedCount = 0;
        let firstError: unknown = null;
        let wasCancelled = false;

        const runWorker = async () => {
            while (true) {
                if (controller.signal.aborted) {
                    wasCancelled = true;
                    return;
                }

                const idx = nextIndex++;
                if (idx >= queue.length) return;

                const entry = queue[idx];
                if (mountedRef.current) {
                    setUploadItems((prev) =>
                        prev.map((item, i) =>
                            i === idx ? { ...item, status: 'uploading' } : item
                        )
                    );
                }

                try {
                    await fileService.uploadFileSmart(
                        entry.file,
                        (percent, info) => {
                            if (!mountedRef.current) return;
                            setUploadItems((prev) =>
                                prev.map((item, i) =>
                                    i === idx
                                        ? {
                                              ...item,
                                              percent,
                                              loadedBytes:
                                                  info?.loadedBytes ??
                                                  Math.round((percent / 100) * item.totalBytes),
                                              status: percent === 100 ? 'done' : 'uploading',
                                          }
                                        : item
                                )
                            );
                        },
                        entry.virtualPath,
                        entry.folderName,
                        controller.signal
                    );

                    uploadedCount++;
                    if (mountedRef.current) {
                        setUploadItems((prev) =>
                            prev.map((item, i) =>
                                i === idx
                                    ? { ...item, percent: 100, loadedBytes: item.totalBytes, status: 'done' }
                                    : item
                            )
                        );
                    }
                } catch (error: unknown) {
                    if (fileService.isAbortError(error) || controller.signal.aborted) {
                        wasCancelled = true;
                        if (mountedRef.current) {
                            setUploadItems((prev) =>
                                prev.map((item, i) =>
                                    i === idx ? { ...item, status: 'cancelled' } : item
                                )
                            );
                        }
                        return;
                    }
                    if (!firstError) {
                        firstError = error;
                    }
                    const itemErr =
                        (error as { response?: { data?: { error?: string } }; message?: string })
                            ?.response?.data?.error ||
                        (error instanceof Error && error.message.trim()
                            ? error.message
                            : 'Upload failed');
                    if (mountedRef.current) {
                        setUploadItems((prev) =>
                            prev.map((item, i) =>
                                i === idx ? { ...item, status: 'error', error: itemErr } : item
                            )
                        );
                    }
                }
            }
        };

        try {
            const workerCount = Math.min(UPLOAD_CONCURRENCY, queue.length);
            await Promise.all(Array.from({ length: workerCount }, () => runWorker()));

            if (!wasCancelled && !controller.signal.aborted && emptyDirs.length > 0) {
                for (const dir of emptyDirs) {
                    try {
                        await fileService.createFolder(dir.parentPath, dir.name);
                    } catch {
                        // Folder may already exist
                    }
                }
            }

            if (!mountedRef.current) {
                return;
            }

            if (wasCancelled || controller.signal.aborted) {
                addToast(
                    uploadedCount > 0
                        ? `Upload cancelled (${uploadedCount} already uploaded)`
                        : 'Upload cancelled',
                    'info'
                );
                if (uploadedCount > 0) {
                    emitStorageChanged();
                    onFileUploaded?.();
                }
                setUploadItems([]);
            } else if (firstError) {
                console.error('File upload error:', firstError);
                const failedCount = queue.length - uploadedCount;
                const msg =
                    (firstError as { response?: { data?: { error?: string } }; message?: string })
                        ?.response?.data?.error ||
                    (firstError instanceof Error && firstError.message.trim()
                        ? firstError.message
                        : uploadedCount > 0
                          ? `Uploaded ${uploadedCount} files, ${failedCount} failed`
                          : 'Failed to upload file');
                addToast(msg, 'error');
                if (uploadedCount > 0) {
                    emitStorageChanged();
                    onFileUploaded?.();
                }
            } else {
                emitStorageChanged();
                onFileUploaded?.();
                addToast(
                    queue.length === 1
                        ? `Uploaded "${queue[0].file.name}"`
                        : `Uploaded ${uploadedCount} files`,
                    'success'
                );

                clearTimerRef.current = window.setTimeout(() => {
                    clearTimerRef.current = null;
                    if (!mountedRef.current || activeUploadRef.current) return;
                    setUploadItems([]);
                }, 900);
            }
        } finally {
            activeUploadRef.current = false;
            if (abortControllerRef.current === controller) {
                abortControllerRef.current = null;
            }
            if (mountedRef.current) {
                setIsUploading(false);
            }
        }
    };

    const handleFileUpload = async (files: FileList | null, isFolder: boolean = false) => {
        if (!files || files.length === 0) return;

        if (isUploadInProgress()) {
            notifyUploadInProgress();
            if (fileInputRef.current) fileInputRef.current.value = '';
            if (folderInputRef.current) folderInputRef.current.value = '';
            return;
        }

        const fileArray = Array.from(files);

        if (isFolder && fileArray.length > 0) {
            const firstFilePath =
                (fileArray[0] as File & { webkitRelativePath?: string }).webkitRelativePath ||
                fileArray[0].name;
            const pathParts = firstFilePath.split('/');
            const detectedFolderName = pathParts.length > 1 ? pathParts[0] : 'My Folder';

            setPendingFiles(fileArray);
            setDefaultFolderName(detectedFolderName);
            setIsCreatingNewFolder(false);
            setShowFolderModal(true);
        } else {
            await uploadQueue(buildQueuedUploads(fileArray, false, undefined, currentPath));
        }

        if (fileInputRef.current) fileInputRef.current.value = '';
        if (folderInputRef.current) folderInputRef.current.value = '';
    };

    const handleDroppedDataTransfer = (dataTransfer: DataTransfer) => {
        if (isUploadInProgress()) {
            notifyUploadInProgress();
            return;
        }

        const targetPath = currentPath || '/';
        const items = dataTransfer.items;

        // Extract entries synchronously before the browser clears DataTransfer after the drop event
        const entries: WebKitFileSystemEntry[] = [];
        if (items && items.length > 0) {
            for (let i = 0; i < items.length; i++) {
                const item = items[i] as DataTransferItemWithEntry;
                if (typeof item.webkitGetAsEntry === 'function') {
                    const entry = item.webkitGetAsEntry();
                    if (entry) {
                        entries.push(entry);
                    }
                }
            }
        }

        const fallbackFiles = Array.from(dataTransfer.files || []);

        if (entries.length > 0) {
            traversingDropRef.current = true;
            void (async () => {
                try {
                    const { queued, emptyDirs } = await traverseEntries(entries, targetPath);
                    traversingDropRef.current = false;
                    if (!mountedRef.current) return;
                    if (queued.length > 0 || emptyDirs.length > 0) {
                        await uploadQueue(queued, emptyDirs);
                    } else if (fallbackFiles.length > 0) {
                        await uploadQueue(buildQueuedUploads(fallbackFiles, false, undefined, targetPath));
                    }
                } finally {
                    traversingDropRef.current = false;
                }
            })();
            return;
        }

        if (fallbackFiles.length > 0) {
            void uploadQueue(buildQueuedUploads(fallbackFiles, false, undefined, targetPath));
        }
    };

    const handleFolderNameConfirm = async (folderName: string) => {
        setShowFolderModal(false);

        if (isUploadInProgress()) {
            notifyUploadInProgress();
            if (folderInputRef.current) {
                folderInputRef.current.value = '';
            }
            if (mountedRef.current) {
                setPendingFiles([]);
                setIsCreatingNewFolder(false);
            }
            return;
        }

        if (isCreatingNewFolder) {
            try {
                activeUploadRef.current = true;
                setIsUploading(true);
                await fileService.createFolder(currentPath || '/', folderName);
                emitStorageChanged();
                onFileUploaded?.();
                addToast(`Folder "${folderName}" created`, 'success');
            } catch (error) {
                console.error('Folder creation error:', error);
                addToast('Failed to create folder', 'error');
            } finally {
                activeUploadRef.current = false;
                if (mountedRef.current) {
                    setIsUploading(false);
                    setIsCreatingNewFolder(false);
                }
            }
        } else {
            await uploadQueue(buildQueuedUploads(pendingFiles, true, folderName, currentPath));
            if (mountedRef.current) {
                setPendingFiles([]);
            }
        }
    };

    const handleFolderNameCancel = () => {
        setShowFolderModal(false);
        setPendingFiles([]);
        setIsCreatingNewFolder(false);
        if (folderInputRef.current) {
            folderInputRef.current.value = '';
        }
    };

    const handleCancelUpload = () => {
        if (abortControllerRef.current) {
            abortControllerRef.current.abort();
        }
    };

    const handleUploadFilesClick = () => {
        fileInputRef.current?.click();
    };

    const handleUploadFolderClick = () => {
        folderInputRef.current?.click();
    };

    const handleCreateFolderClick = () => {
        if (!canCreateFolder) return;

        setPendingFiles([]);
        setDefaultFolderName('New Folder');
        setIsCreatingNewFolder(true);
        setShowFolderModal(true);
    };

    useImperativeHandle(ref, () => ({
        handleDroppedFiles: (files: FileList) => {
            if (isUploadInProgress()) {
                notifyUploadInProgress();
                return;
            }
            void handleFileUpload(files, false);
        },
        handleDroppedDataTransfer,
    }));

    const activeUploads = uploadItems.filter((u) => u.status === 'uploading');
    const errorUploads = uploadItems.filter((u) => u.status === 'error');
    const activeUpload = activeUploads[0] || errorUploads[0] || uploadItems[uploadItems.length - 1];
    const doneCount = uploadItems.filter((u) => u.status === 'done').length;

    const visibleItems = [
        ...activeUploads,
        ...errorUploads,
        ...uploadItems.filter((u) => u.status === 'queued'),
        ...uploadItems.filter(
            (u) => u.status !== 'uploading' && u.status !== 'error' && u.status !== 'queued'
        ),
    ].slice(0, 4);

    return (
        <>
            <input
                ref={fileInputRef}
                type="file"
                multiple
                tabIndex={-1}
                aria-hidden="true"
                style={{ display: 'none' }}
                onChange={(e) => handleFileUpload(e.target.files, false)}
            />
            <input
                ref={folderInputRef}
                type="file"
                multiple
                tabIndex={-1}
                aria-hidden="true"
                // @ts-expect-error webkitdirectory is supported by browsers
                webkitdirectory="true"
                style={{ display: 'none' }}
                onChange={(e) => handleFileUpload(e.target.files, true)}
            />

            {!isTrashRoute && (
                <section className={styles.actionBar} aria-label="File actions">
                    <div className={styles.actionGroup}>
                        <button
                            type="button"
                            className={styles.primaryAction}
                            onClick={handleUploadFilesClick}
                            disabled={isUploading}
                        >
                            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                                <polyline points="17 8 12 3 7 8" />
                                <line x1="12" y1="3" x2="12" y2="15" />
                            </svg>
                            <span>Upload</span>
                        </button>

                        <button
                            type="button"
                            className={styles.secondaryAction}
                            onClick={handleUploadFolderClick}
                            disabled={isUploading}
                        >
                            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
                                <polyline points="12 11 12 17" />
                                <polyline points="9 14 12 11 15 14" />
                            </svg>
                            <span>Upload folder</span>
                        </button>

                        {canCreateFolder && (
                            <button
                                type="button"
                                className={styles.secondaryAction}
                                disabled={isUploading}
                                onClick={handleCreateFolderClick}
                                title="Create new folder"
                            >
                                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className={styles.folderAccentIcon} aria-hidden="true">
                                    <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
                                    <line x1="12" y1="11" x2="12" y2="17" />
                                    <line x1="9" y1="14" x2="15" y2="14" />
                                </svg>
                                <span>New folder</span>
                            </button>
                        )}
                    </div>

                    {!isFavouritesRoute && (
                        <span className={styles.shortcutHint}>
                            Drop files or folders anywhere · {pasteShortcut} to paste
                        </span>
                    )}
                </section>
            )}

            {(isUploading || uploadItems.length > 0) && (
                <div className={styles.uploadTray} role="status" aria-live="polite">
                    <div className={styles.uploadHeader}>
                        <div className={styles.loaderInline}>
                            {isUploading && <DataPulseLoader width={20} height={20} />}
                            <span className={styles.uploadCount}>
                                {!isUploading
                                    ? errorUploads.length > 0
                                        ? `Upload failed (${errorUploads.length}/${uploadItems.length})`
                                        : uploadItems.length > 1
                                          ? `Uploaded ${doneCount}/${uploadItems.length}`
                                          : 'Upload complete'
                                    : uploadItems.length > 1
                                      ? `Uploading ${doneCount}/${uploadItems.length} done`
                                      : activeUpload?.isChunked
                                        ? 'Chunked upload'
                                        : 'Uploading...'}
                            </span>
                        </div>
                        {isUploading && uploadItems.length > 0 ? (
                            <button
                                type="button"
                                className={styles.cancelUploadBtn}
                                onClick={handleCancelUpload}
                                title="Cancel upload"
                            >
                                Cancel
                            </button>
                        ) : (
                            !isUploading &&
                            uploadItems.length > 0 && (
                                <button
                                    type="button"
                                    className={styles.cancelUploadBtn}
                                    onClick={() => setUploadItems([])}
                                    title="Dismiss upload summary"
                                >
                                    Dismiss
                                </button>
                            )
                        )}
                    </div>

                    <div className={styles.uploadItemsList}>
                        {visibleItems.map((item) => (
                            <div
                                key={item.id}
                                className={`${styles.uploadItem} ${item.status === 'error' ? styles.uploadItemError : ''}`}
                            >
                                <div className={styles.uploadItemTop}>
                                    <span className={styles.uploadItemName} title={item.name}>
                                        {item.name}
                                    </span>
                                    <span className={styles.uploadItemPct}>
                                        {item.status === 'error' ? 'Failed' : `${item.percent}%`}
                                    </span>
                                </div>
                                <div
                                    className={styles.progressBar}
                                    role="progressbar"
                                    aria-label={`Upload progress for ${item.name}`}
                                    aria-valuenow={item.percent}
                                    aria-valuemin={0}
                                    aria-valuemax={100}
                                >
                                    <div
                                        className={styles.progressFill}
                                        style={{ width: `${item.percent}%` }}
                                    />
                                </div>
                                <div className={styles.uploadItemBytes}>
                                    {fileService.formatFileSize(item.loadedBytes)} / {fileService.formatFileSize(item.totalBytes)}
                                </div>
                                {item.status === 'error' && item.error && (
                                    <div className={styles.uploadItemErrorText} role="alert">
                                        {item.error}
                                    </div>
                                )}
                            </div>
                        ))}
                        {uploadItems.length > 4 && (
                            <div className={styles.moreFilesHint}>
                                +{uploadItems.length - 4} more file{uploadItems.length - 4 > 1 ? 's' : ''}
                            </div>
                        )}
                    </div>
                </div>
            )}

            <FolderNameModal
                isOpen={showFolderModal}
                defaultName={defaultFolderName}
                onConfirm={handleFolderNameConfirm}
                onCancel={handleFolderNameCancel}
                title={isCreatingNewFolder ? 'Create New Folder' : 'Name Uploaded Folder'}
                confirmText={isCreatingNewFolder ? 'Create' : 'Upload'}
            />
        </>
    );
});

ManageFiles.displayName = 'ManageFiles';

export default ManageFiles;