import { useCallback, useEffect, useState, useRef } from 'react';
import { useSearchParams } from 'react-router-dom';
import { authService } from '../../services/authService';
import { normalizePath } from '../../utils/pathUtils';
import styles from './storage.module.scss';
import ToolBar from '../../elements/toolBar/toolbar';
import SearchBar from '../../elements/searchBar/searchbar';
import ManageFiles, { type ManageFilesHandle } from '../../elements/manageFiles/manageFiles';
import Breadcrumbs from '../../elements/breadcrumbs/breadcrumbs';
import FileList from '../../elements/fileList/fileList';
import FullPageLoader from '../../elements/FullPageLoader/FullPageLoader';
import { useClipboardUpload } from '../../hooks/useClipboardUpload';

interface StorageProps {
    onLogout: () => void;
}

export default function Storage({ onLogout }: StorageProps) {
    const [loading, setLoading] = useState(true);
    const [refreshTrigger, setRefreshTrigger] = useState(0);
    const [searchParams, setSearchParams] = useSearchParams();
    const [isDragging, setIsDragging] = useState(false);
    const dragCounterRef = useRef(0);
    const manageFilesRef = useRef<ManageFilesHandle | null>(null);

    const currentPath = normalizePath(searchParams.get('path') || '/');
    const previewFileId = searchParams.get('preview');

    const handlePreviewConsumed = useCallback(() => {
        setSearchParams(
            (prev) => {
                if (!prev.has('preview')) return prev;
                const next = new URLSearchParams(prev);
                next.delete('preview');
                return next;
            },
            { replace: true }
        );
    }, [setSearchParams]);

    useEffect(() => {
        loadUser();
        return () => {
            document.body.style.overflow = 'unset';
        };
    }, []);

    const loadUser = async () => {
        try {
            await authService.getMe();
        } catch (error) {
            console.error('Failed to load user:', error);
            await authService.logout();
            onLogout();
        } finally {
            setLoading(false);
        }
    };

    const handleFileUploaded = () => {
        setRefreshTrigger(prev => prev + 1);
    };

    useClipboardUpload({
        currentPath,
        onUploaded: handleFileUploaded,
        enabled: !loading,
    });

    const handleDragEnter = (e: React.DragEvent) => {
        e.preventDefault();
        e.stopPropagation();

        if (loading || e.dataTransfer.types.includes('application/json')) {
            return;
        }

        dragCounterRef.current++;
        if (e.dataTransfer.items && e.dataTransfer.items.length > 0) {
            setIsDragging(true);
        }
    };

    const handleDragLeave = (e: React.DragEvent) => {
        e.preventDefault();
        e.stopPropagation();

        if (loading || e.dataTransfer.types.includes('application/json')) {
            return;
        }

        dragCounterRef.current--;
        if (dragCounterRef.current <= 0) {
            dragCounterRef.current = 0;
            setIsDragging(false);
        }
    };

    const handleDragOver = (e: React.DragEvent) => {
        e.preventDefault();
        e.stopPropagation();

        if (e.dataTransfer.types.includes('application/json')) {
            return;
        }
    };

    const handleDrop = (e: React.DragEvent) => {
        e.preventDefault();
        e.stopPropagation();
        setIsDragging(false);
        dragCounterRef.current = 0;

        if (loading || e.dataTransfer.types.includes('application/json')) {
            return;
        }

        if (manageFilesRef.current?.handleDroppedDataTransfer) {
            manageFilesRef.current.handleDroppedDataTransfer(e.dataTransfer);
        } else if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
            manageFilesRef.current?.handleDroppedFiles?.(e.dataTransfer.files);
        }
    };

    return (
        <div
            className={styles.storageWrapper}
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
                            <Breadcrumbs currentPath={currentPath} basePath="/storage" onFileMove={handleFileUploaded} />

                            <FileList
                                refreshTrigger={refreshTrigger}
                                currentPath={currentPath}
                                previewFileId={previewFileId}
                                onPreviewConsumed={handlePreviewConsumed}
                            />
                        </>
                    )}
                </div>
                <ManageFiles ref={manageFilesRef} onFileUploaded={handleFileUploaded} currentPath={currentPath} />
            </ToolBar>
        </div>
    );
}
