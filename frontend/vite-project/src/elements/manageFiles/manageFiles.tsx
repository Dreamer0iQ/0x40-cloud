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

    return (
        <section className={styles.manageFiles}>
            <h3 className={styles.title}>Manage files</h3>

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

            {isUploading && (
                <div className={styles.uploadProgress}>
                    <div className={styles.uploadHeader}>
                        <div className={styles.loaderInline}>
                            <DataPulseLoader width={24} height={24} />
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

            <button
                className={styles.menuItem}
                onClick={handleUploadFilesClick}
                disabled={isUploading}
            >
                <svg width="24" height="24" viewBox="0 0 60 60" fill="none" xmlns="http://www.w3.org/2000/svg">
                    <path d="M33.75 7.5H30H17.5C14.7386 7.5 12.5 9.73857 12.5 12.5V47.5C12.5 50.2615 14.7386 52.5 17.5 52.5H18.75M33.75 7.5L47.5 21.5625M33.75 7.5V19.0625C33.75 20.4432 34.8693 21.5625 36.25 21.5625H47.5M47.5 21.5625V24.375V30V47.5C47.5 50.2615 45.2615 52.5 42.5 52.5H41.25" stroke="currentColor" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
                    <path d="M30 52.5V32.5M30 32.5L36.25 38.75M30 32.5L23.75 38.75" stroke="currentColor" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
                <span>Upload files</span>
            </button>

            <button
                className={styles.menuItem}
                onClick={handleUploadFolderClick}
                disabled={isUploading}
            >
                <svg width="24" height="24" viewBox="0 0 60 60" fill="none" xmlns="http://www.w3.org/2000/svg">
                    <path d="M22.5 32.5H37.5M30 25V40M30.1568 15.1568L29.8432 14.8432C28.9785 13.9784 28.546 13.546 28.0415 13.2368C27.594 12.9627 27.1063 12.7606 26.5963 12.6382C26.0208 12.5 25.4092 12.5 24.1863 12.5H15.5C12.6997 12.5 11.2996 12.5 10.2301 13.045C9.28923 13.5243 8.52432 14.2892 8.04497 15.2301C7.5 16.2996 7.5 17.6997 7.5 20.5V39.5C7.5 42.3003 7.5 43.7005 8.04497 44.77C8.52432 45.7108 9.28923 46.4757 10.2301 46.955C11.2996 47.5 12.6997 47.5 15.5 47.5H44.5C47.3002 47.5 48.7005 47.5 49.77 46.955C50.7108 46.4757 51.4757 45.7108 51.955 44.77C52.5 43.7005 52.5 42.3003 52.5 39.5V25.5C52.5 22.6997 52.5 21.2996 51.955 20.2301C51.4757 19.2892 50.7108 18.5243 49.77 18.045C48.7005 17.5 47.3002 17.5 44.5 17.5H35.8137C34.5907 17.5 33.9792 17.5 33.4037 17.3618C32.8937 17.2394 32.406 17.0373 31.9585 16.7632C31.454 16.454 31.0215 16.0216 30.1568 15.1568Z" stroke="currentColor" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
                <span>Upload folder</span>
            </button>

            {canCreateFolder && (
                <button
                    className={styles.menuItem}
                    disabled={isUploading}
                    onClick={handleCreateFolderClick}
                    title="Create new folder"
                >
                    <svg width="24" height="24" viewBox="0 0 60 60" fill="none" xmlns="http://www.w3.org/2000/svg">
                        <path d="M22.5 32.5H37.5M30 25V40M30.1568 15.1568L29.8432 14.8432C28.9785 13.9784 28.546 13.546 28.0415 13.2368C27.594 12.9627 27.1063 12.7606 26.5963 12.6382C26.0208 12.5 25.4092 12.5 24.1863 12.5H15.5C12.6997 12.5 11.2996 12.5 10.2301 13.045C9.28923 13.5243 8.52432 14.2892 8.04497 15.2301C7.5 16.2996 7.5 17.6997 7.5 20.5V39.5C7.5 42.3003 7.5 43.7005 8.04497 44.77C8.52432 45.7108 9.28923 46.4757 10.2301 46.955C11.2996 47.5 12.6997 47.5 15.5 47.5H44.5C47.3002 47.5 48.7005 47.5 49.77 46.955C50.7108 46.4757 51.4757 45.7108 51.955 44.77C52.5 43.7005 52.5 42.3003 52.5 39.5V25.5C52.5 22.6997 52.5 21.2996 51.955 20.2301C51.4757 19.2892 50.7108 18.5243 49.77 18.045C48.7005 17.5 47.3002 17.5 44.5 17.5H35.8137C34.5907 17.5 33.9792 17.5 33.4037 17.3618C32.8937 17.2394 32.406 17.0373 31.9585 16.7632C31.454 16.454 31.0215 16.0216 30.1568 15.1568Z" stroke="currentColor" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
                    </svg>
                    <span>New folder</span>
                </button>
            )}

            <FolderNameModal
                isOpen={showFolderModal}
                defaultName={defaultFolderName}
                onConfirm={handleFolderNameConfirm}
                onCancel={handleFolderNameCancel}
                title={isCreatingNewFolder ? 'Create New Folder' : 'Name Uploaded Folder'}
                confirmText={isCreatingNewFolder ? 'Create' : 'Upload'}
            />
        </section>
    );
});

ManageFiles.displayName = 'ManageFiles';

export default ManageFiles;