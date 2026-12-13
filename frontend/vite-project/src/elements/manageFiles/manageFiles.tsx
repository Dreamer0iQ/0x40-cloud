import { useRef, useState, forwardRef, useImperativeHandle } from 'react';
import { useLocation } from 'react-router-dom';
import styles from './manageFiles.module.scss';
import { fileService } from '../../services/fileService';
import FolderNameModal from '../folderNameModal/folderNameModal';
import DataPulseLoader from '../Logo/DataPulseLoader';
import { useToast } from '../../contexts/toastContext';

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
    status: 'uploading' | 'done' | 'cancelled' | 'error';
    isChunked: boolean;
}

const CHUNK_THRESHOLD_BYTES = 5 * 1024 * 1024;

const ManageFiles = forwardRef(({ onFileUploaded, currentPath }: ManageFilesProps, ref) => {
    const fileInputRef = useRef<HTMLInputElement>(null);
    const folderInputRef = useRef<HTMLInputElement>(null);
    const abortControllerRef = useRef<AbortController | null>(null);

    const [isUploading, setIsUploading] = useState(false);
    const [uploadItems, setUploadItems] = useState<ActiveUploadItem[]>([]);
    const [showFolderModal, setShowFolderModal] = useState(false);
    const [pendingFiles, setPendingFiles] = useState<File[]>([]);
    const [defaultFolderName, setDefaultFolderName] = useState('');
    const [isCreatingNewFolder, setIsCreatingNewFolder] = useState(false);

    const location = useLocation();
    const { addToast } = useToast();

    const isStorageRoute = location.pathname.startsWith('/storage');
    const canCreateFolder = isStorageRoute;

    const handleFileUpload = async (files: FileList | null, isFolder: boolean = false) => {
        if (!files || files.length === 0) return;

        const fileArray = Array.from(files);

        if (isFolder && fileArray.length > 0) {
            const firstFilePath = (fileArray[0] as File & { webkitRelativePath?: string }).webkitRelativePath || fileArray[0].name;
            const pathParts = firstFilePath.split('/');
            const detectedFolderName = pathParts.length > 1 ? pathParts[0] : 'My Folder';

            setPendingFiles(fileArray);
            setDefaultFolderName(detectedFolderName);
            setIsCreatingNewFolder(false);
            setShowFolderModal(true);
        } else {
            await uploadFiles(fileArray, false, undefined, currentPath);
        }

        if (fileInputRef.current) fileInputRef.current.value = '';
        if (folderInputRef.current) folderInputRef.current.value = '';
    };

    const handleFolderNameConfirm = async (folderName: string) => {
        setShowFolderModal(false);

        if (isCreatingNewFolder) {
            try {
                setIsUploading(true);
                await fileService.createFolder(currentPath || '/', folderName);
                onFileUploaded?.();
                addToast(`Folder "${folderName}" created`, 'success');
            } catch (error) {
                console.error('Folder creation error:', error);
                addToast('Failed to create folder', 'error');
            } finally {
                setIsUploading(false);
                setIsCreatingNewFolder(false);
            }
        } else {
            await uploadFiles(pendingFiles, true, folderName, currentPath);
            setPendingFiles([]);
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

    const uploadFiles = async (
        fileArray: File[],
        isFolder: boolean = false,
        customFolderName?: string,
        targetPath?: string
    ) => {
        if (fileArray.length === 0) return;

        const controller = new AbortController();
        abortControllerRef.current = controller;

        const initialItems: ActiveUploadItem[] = fileArray.map((f, idx) => ({
            id: `${Date.now()}-${idx}`,
            name: f.name,
            totalBytes: f.size,
            loadedBytes: 0,
            percent: 0,
            status: 'uploading',
            isChunked: f.size > CHUNK_THRESHOLD_BYTES,
        }));

        setUploadItems(initialItems);
        setIsUploading(true);

        let uploadedCount = 0;

        try {
            for (let i = 0; i < fileArray.length; i++) {
                if (controller.signal.aborted) {
                    throw new DOMException('Upload cancelled', 'AbortError');
                }

                const file = fileArray[i];
                let virtualPath = targetPath || '/';
                let folderName: string | undefined = undefined;

                if (isFolder) {
                    folderName = customFolderName || 'Uploaded Folder';
                    const relativePath =
                        (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
                    const pathParts = relativePath.split('/');
                    pathParts.pop();
                    if (pathParts.length > 0 && folderName) {
                        pathParts[0] = folderName;
                    }
                    if (targetPath && targetPath !== '/') {
                        const prefix = targetPath.endsWith('/') ? targetPath : targetPath + '/';
                        virtualPath = prefix + (pathParts.length > 0 ? pathParts.join('/') + '/' : '');
                    } else {
                        virtualPath = pathParts.length > 0 ? '/' + pathParts.join('/') + '/' : '/';
                    }
                }

                await fileService.uploadFileSmart(
                    file,
                    (percent, info) => {
                        setUploadItems((prev) =>
                            prev.map((item, idx) =>
                                idx === i
                                    ? {
                                          ...item,
                                          percent,
                                          loadedBytes: info?.loadedBytes ?? Math.round((percent / 100) * item.totalBytes),
                                          status: percent === 100 ? 'done' : 'uploading',
                                      }
                                    : item
                            )
                        );
                    },
                    virtualPath,
                    folderName,
                    controller.signal
                );

                uploadedCount++;
                setUploadItems((prev) =>
                    prev.map((item, idx) =>
                        idx === i
                            ? { ...item, percent: 100, loadedBytes: item.totalBytes, status: 'done' }
                            : item
                    )
                );
            }

            onFileUploaded?.();
            addToast(
                fileArray.length === 1
                    ? `Uploaded "${fileArray[0].name}"`
                    : `Uploaded ${uploadedCount} files`,
                'success'
            );

            setTimeout(() => {
                setUploadItems([]);
                setIsUploading(false);
            }, 900);
        } catch (error: unknown) {
            if (fileService.isAbortError(error)) {
                addToast(
                    uploadedCount > 0
                        ? `Upload cancelled (${uploadedCount} already uploaded)`
                        : 'Upload cancelled',
                    'info'
                );
                if (uploadedCount > 0) {
                    onFileUploaded?.();
                }
            } else {
                console.error('File upload error:', error);
                const msg =
                    (error as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                    'Failed to upload file';
                addToast(msg, 'error');
            }
            setIsUploading(false);
            setUploadItems([]);
        } finally {
            abortControllerRef.current = null;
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
            handleFileUpload(files, false);
        },
    }));

    const activeUpload = uploadItems.find((u) => u.status === 'uploading') || uploadItems[uploadItems.length - 1];
    const doneCount = uploadItems.filter((u) => u.status === 'done').length;

    const isTrashRoute = location.pathname.startsWith('/trash');

    return (
        <>
            <input
                ref={fileInputRef}
                type="file"
                multiple
                style={{ display: 'none' }}
                onChange={(e) => handleFileUpload(e.target.files, false)}
            />
            <input
                ref={folderInputRef}
                type="file"
                multiple
                // @ts-expect-error webkitdirectory is supported by browsers
                webkitdirectory="true"
                style={{ display: 'none' }}
                onChange={(e) => handleFileUpload(e.target.files, true)}
            />

            {!isTrashRoute && (
                <section className={styles.actionBar} aria-label="File actions">
                    <div className={styles.actionGroup}>
                        <button
                            className={styles.primaryAction}
                            onClick={handleUploadFilesClick}
                            disabled={isUploading}
                        >
                            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                                <polyline points="17 8 12 3 7 8" />
                                <line x1="12" y1="3" x2="12" y2="15" />
                            </svg>
                            <span>Upload</span>
                        </button>

                        <button
                            className={styles.secondaryAction}
                            onClick={handleUploadFolderClick}
                            disabled={isUploading}
                        >
                            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                                <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
                                <polyline points="12 11 12 17" />
                                <polyline points="9 14 12 11 15 14" />
                            </svg>
                            <span>Upload folder</span>
                        </button>

                        {canCreateFolder && (
                            <button
                                className={styles.secondaryAction}
                                disabled={isUploading}
                                onClick={handleCreateFolderClick}
                                title="Create new folder"
                            >
                                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" className={styles.folderAccentIcon}>
                                    <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
                                    <line x1="12" y1="11" x2="12" y2="17" />
                                    <line x1="9" y1="14" x2="15" y2="14" />
                                </svg>
                                <span>New folder</span>
                            </button>
                        )}
                    </div>

                    <span className={styles.shortcutHint}>Drop files anywhere · Ctrl+V to paste</span>
                </section>
            )}

            {isUploading && (
                <div className={styles.uploadTray}>
                    <div className={styles.uploadHeader}>
                        <div className={styles.loaderInline}>
                            <DataPulseLoader width={20} height={20} />
                            <span className={styles.uploadCount}>
                                {uploadItems.length > 1
                                    ? `Uploading ${Math.min(doneCount + 1, uploadItems.length)}/${uploadItems.length}`
                                    : activeUpload?.isChunked
                                        ? 'Chunked upload'
                                        : 'Uploading...'}
                            </span>
                        </div>
                        {uploadItems.length > 0 && (
                            <button
                                type="button"
                                className={styles.cancelUploadBtn}
                                onClick={handleCancelUpload}
                                title="Cancel upload"
                            >
                                Cancel
                            </button>
                        )}
                    </div>

                    <div className={styles.uploadItemsList}>
                        {uploadItems.slice(0, 4).map((item) => (
                            <div key={item.id} className={styles.uploadItem}>
                                <div className={styles.uploadItemTop}>
                                    <span className={styles.uploadItemName} title={item.name}>
                                        {item.name}
                                    </span>
                                    <span className={styles.uploadItemPct}>{item.percent}%</span>
                                </div>
                                <div className={styles.progressBar}>
                                    <div
                                        className={styles.progressFill}
                                        style={{ width: `${item.percent}%` }}
                                    />
                                </div>
                                <div className={styles.uploadItemBytes}>
                                    {fileService.formatFileSize(item.loadedBytes)} / {fileService.formatFileSize(item.totalBytes)}
                                </div>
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