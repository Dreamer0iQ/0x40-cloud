import { useEffect, useState } from 'react';
import type { FileMetadata } from '../../types/file';
import { fileService } from '../../services/fileService';
import styles from './recommendations.module.scss';
import FileContextMenu from '../fileContextMenu/fileContextMenu';
import FilePreview, { isStreamableFile } from '../filePreview/filePreview';
import LogoMonochrome from '../Logo/LogoMonochrome';
import DataPulseLoader from '../Logo/DataPulseLoader';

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

    const src = file.has_thumbnail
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

    useEffect(() => {
        loadRecentFiles();
    }, [refreshTrigger, limit, type]);

    const loadRecentFiles = async () => {
        try {
            setLoading(true);
            let loadedFiles: FileMetadata[] = [];
            if (type === 'suggested') {
                loadedFiles = await fileService.getSuggestedFiles(limit);
            } else if (type === 'images') {
                loadedFiles = await fileService.getImages(limit);
            } else {
                loadedFiles = await fileService.getRecentFiles(limit);
            }
            setFiles(loadedFiles);
        } catch (error) {
            console.error('Failed to load files:', error);
        } finally {
            setLoading(false);
        }
    };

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
            await fileService.downloadFile(file.id, file.original_name);
        } catch (error) {
            console.error('Failed to download file:', error);
        }
        handleMenuClose();
    };

    const handlePreview = (file: FileMetadata) => {
        // Streamable formats (video, audio, images, PDF) stream directly with HTTP Range 206 - no size limit!
        if (!isStreamableFile(file.original_name, file.mime_type) && file.size > 25 * 1024 * 1024) {
            if (confirm(`File is large for document preview (${fileService.formatFileSize(file.size)}). Download instead?`)) {
                handleDownload(file);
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
        if (activeMenuFileId) {
            if (confirm('Are you sure you want to delete this file?')) {
                try {
                    await fileService.deleteFile(activeMenuFileId);
                    await loadRecentFiles();
                } catch (error) {
                    console.error('Failed to delete file:', error);
                    alert('Failed to delete file');
                }
            }
        }
        handleMenuClose();
    };

    const handleRenameSubmit = async (fileId: string) => {
        if (!newFileName.trim()) {
            setRenamingFileId(null);
            return;
        }

        try {
            await fileService.renameFile(fileId, newFileName.trim());
            setRenamingFileId(null);
            await loadRecentFiles();
        } catch (error) {
            console.error('Failed to rename file:', error);
            alert('Failed to rename file');
            setRenamingFileId(null);
        }
    };

    const handleRenameCancel = () => {
        setRenamingFileId(null);
        setNewFileName('');
    };

    const getFileIcon = (extension: string) => {
        const ext = extension.toUpperCase();

        switch (ext) {
            case 'DOCX':
            case 'DOC':
                return (
                    <div className={styles.iconWrapper}>
                        <svg width="48" height="48" viewBox="0 0 60 60" fill="none" xmlns="http://www.w3.org/2000/svg">
                            <path d="M47.5 22.5V44.5C47.5 47.3002 47.5 48.7005 46.955 49.77C46.4757 50.7108 45.7108 51.4757 44.77 51.955C43.7005 52.5 42.3003 52.5 39.5 52.5H20.5C17.6997 52.5 16.2996 52.5 15.2301 51.955C14.2892 51.4757 13.5243 50.7108 13.045 49.77C12.5 48.7005 12.5 47.3002 12.5 44.5V15.5C12.5 12.6997 12.5 11.2996 13.045 10.2301C13.5243 9.28923 14.2892 8.52432 15.2301 8.04497C16.2996 7.5 17.6997 7.5 20.5 7.5H32.5M47.5 22.5L32.5 7.5M47.5 22.5H35C33.6193 22.5 32.5 21.3807 32.5 20V7.5" stroke="#3B82F6" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
                        </svg>
                        <span className={styles.fileExtension}>{ext}</span>
                    </div>
                );
            case 'XLS':
            case 'XLSX':
            case 'CSV':
                return (
                    <div className={styles.iconWrapper}>
                        <svg width="48" height="48" viewBox="0 0 60 60" fill="none" xmlns="http://www.w3.org/2000/svg">
                            <path d="M47.5 22.5V44.5C47.5 47.3002 47.5 48.7005 46.955 49.77C46.4757 50.7108 45.7108 51.4757 44.77 51.955C43.7005 52.5 42.3003 52.5 39.5 52.5H20.5C17.6997 52.5 16.2996 52.5 15.2301 51.955C14.2892 51.4757 13.5243 50.7108 13.045 49.77C12.5 48.7005 12.5 47.3002 12.5 44.5V15.5C12.5 12.6997 12.5 11.2996 13.045 10.2301C13.5243 9.28923 14.2892 8.52432 15.2301 8.04497C16.2996 7.5 17.6997 7.5 20.5 7.5H32.5M47.5 22.5L32.5 7.5M47.5 22.5H35C33.6193 22.5 32.5 21.3807 32.5 20V7.5" stroke="#10B981" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
                        </svg>
                        <span className={styles.fileExtension}>{ext}</span>
                    </div>
                );
            case 'PDF':
                return (
                    <div className={styles.iconWrapper}>
                        <svg width="48" height="48" viewBox="0 0 60 60" fill="none" xmlns="http://www.w3.org/2000/svg">
                            <path d="M47.5 22.5V44.5C47.5 47.3002 47.5 48.7005 46.955 49.77C46.4757 50.7108 45.7108 51.4757 44.77 51.955C43.7005 52.5 42.3003 52.5 39.5 52.5H20.5C17.6997 52.5 16.2996 52.5 15.2301 51.955C14.2892 51.4757 13.5243 50.7108 13.045 49.77C12.5 48.7005 12.5 47.3002 12.5 44.5V15.5C12.5 12.6997 12.5 11.2996 13.045 10.2301C13.5243 9.28923 14.2892 8.52432 15.2301 8.04497C16.2996 7.5 17.6997 7.5 20.5 7.5H32.5M47.5 22.5L32.5 7.5M47.5 22.5H35C33.6193 22.5 32.5 21.3807 32.5 20V7.5" stroke="#EF4444" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
                        </svg>
                        <span className={styles.fileExtension}>{ext}</span>
                    </div>
                );
            case 'MP3':
            case 'WAV':
            case 'FLAC':
            case 'OGG':
            case 'M4A':
            case 'AAC':
            case 'OPUS':
                return (
                    <div className={styles.iconWrapper}>
                        <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="#F59E0B" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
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
                        <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="#a18cd1" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
                            <polygon points="5 3 19 12 5 21 5 3" />
                        </svg>
                        <span className={styles.fileExtension}>{ext}</span>
                    </div>
                );
            default:
                return (
                    <div className={styles.iconWrapper}>
                        <svg width="48" height="48" viewBox="0 0 60 60" fill="none" xmlns="http://www.w3.org/2000/svg">
                            <path d="M47.5 22.5V44.5C47.5 47.3002 47.5 48.7005 46.955 49.77C46.4757 50.7108 45.7108 51.4757 44.77 51.955C43.7005 52.5 42.3003 52.5 39.5 52.5H20.5C17.6997 52.5 16.2996 52.5 15.2301 51.955C14.2892 51.4757 13.5243 50.7108 13.045 49.77C12.5 48.7005 12.5 47.3002 12.5 44.5V15.5C12.5 12.6997 12.5 11.2996 13.045 10.2301C13.5243 9.28923 14.2892 8.52432 15.2301 8.04497C16.2996 7.5 17.6997 7.5 20.5 7.5H32.5M47.5 22.5L32.5 7.5M47.5 22.5H35C33.6193 22.5 32.5 21.3807 32.5 20V7.5" stroke="#808080" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
                        </svg>
                        <span className={styles.fileExtension}>{ext}</span>
                    </div>
                );
        }
    };

    if (!loading && files.length === 0) {
        if (type === 'suggested') return null;

        return (
            <div className={styles.fileList} style={{ width: '80%' }}>
                <div className={styles.empty}>
                    <svg width="80" height="80" viewBox="0 0 60 60" fill="none" xmlns="http://www.w3.org/2000/svg">
                        <path d="M33.75 7.5H30H17.5C14.7386 7.5 12.5 9.73857 12.5 12.5V47.5C12.5 50.2615 14.7386 52.5 17.5 52.5H42.5C45.2615 52.5 47.5 50.2615 47.5 47.5V21.5625M33.75 7.5L47.5 21.5625M33.75 7.5V19.0625C33.75 20.4432 34.8693 21.5625 36.25 21.5625H47.5" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
                    </svg>
                    <p>No files uploaded yet</p>
                    <span>Upload your first file using the buttons on the right</span>
                </div>
            </div>
        );
    }

    return (
        <div className={styles.recommendations}>
            <div className={styles.header}>
                <h3>{title}</h3>
            </div>

            {loading ? (
                <div className={styles.loading}>
                    <DataPulseLoader width={60} height={60} />
                </div>
            ) : (
                <div className={styles.filesList}>
                    {files.map((file) => (
                        <div
                            key={file.id}
                            className={styles.fileCard}
                        >
                            <div
                                className={`${styles.fileIconContainer} ${activeMenuFileId === file.id ? styles.menuOpen : ''}`}
                            >
                                <div onClick={() => handlePreview(file)} style={{ cursor: 'pointer' }}>
                                    <FileThumbnail file={file} getFileIcon={getFileIcon} />
                                </div>
                                <button
                                    className={styles.moreButton}
                                    onClick={(e) => handleMenuOpen(e, file.id)}
                                    aria-label="More options"
                                >
                                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
                                        <circle cx="12" cy="5" r="2" fill="currentColor" />
                                        <circle cx="12" cy="12" r="2" fill="currentColor" />
                                        <circle cx="12" cy="19" r="2" fill="currentColor" />
                                    </svg>
                                </button>
                            </div>
                            <div className={styles.fileInfo}>
                                <div className={styles.iconSmall}>
                                    <LogoMonochrome width={16} height={16} color="#808080" />
                                </div>
                                <div className={styles.fileDetails}>
                                    {renamingFileId === file.id ? (
                                        <input
                                            type="text"
                                            className={styles.renameInput}
                                            value={newFileName}
                                            onChange={(e) => setNewFileName(e.target.value)}
                                            onBlur={() => handleRenameSubmit(file.id)}
                                            onKeyDown={(e) => {
                                                if (e.key === 'Enter') handleRenameSubmit(file.id);
                                                if (e.key === 'Escape') handleRenameCancel();
                                            }}
                                            autoFocus
                                        />
                                    ) : (
                                        <div className={styles.fileName} title={file.original_name}>
                                            {file.original_name.slice(0, 30)}{file.original_name.length > 30 ? '...' : ''}
                                        </div>
                                    )}
                                    <div className={styles.fileTime}>{getTimeAgo(file.created_at)}</div>
                                </div>
                            </div>

                            <FileContextMenu
                                isOpen={activeMenuFileId === file.id}
                                onClose={handleMenuClose}
                                onRename={handleRename}
                                onDelete={handleDelete}
                                onDownload={() => handleDownload(file)}
                            />
                        </div>
                    ))}
                </div>
            )}
            {previewFile && (
                <FilePreview
                    file={previewFile}
                    onClose={() => setPreviewFile(null)}
                />
            )}
        </div>
    );
}