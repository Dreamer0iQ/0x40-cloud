import { useEffect, useState, useRef } from 'react';
import { authService } from '../../services/authService';
import { fileService } from '../../services/fileService';
import styles from './trash.module.scss';
import ToolBar from '../../elements/toolBar/toolbar';
import SearchBar from '../../elements/searchBar/searchbar';
import ManageFiles from '../../elements/manageFiles/manageFiles';
import FileList from '../../elements/fileList/fileList';
import FullPageLoader from '../../elements/FullPageLoader/FullPageLoader';
import { useToast } from '../../contexts/toastContext';

export default function Trash() {
    const [loading, setLoading] = useState(true);
    const [emptying, setEmptying] = useState(false);
    const [refreshTrigger, setRefreshTrigger] = useState(0);
    const [isDragging, setIsDragging] = useState(false);
    const dragCounterRef = useRef(0);
    const manageFilesRef = useRef<{ handleDroppedFiles?: (files: FileList) => void } | null>(null);
    const { addToast } = useToast();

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
            window.location.href = '/login';
        } finally {
            setLoading(false);
        }
    };

    const handleFileUploaded = () => {
        setRefreshTrigger(prev => prev + 1);
    };

    const handleEmptyTrash = async () => {
        if (!confirm('Permanently delete ALL files in Trash? This action cannot be undone.')) {
            return;
        }
        try {
            setEmptying(true);
            await fileService.emptyTrash();
            addToast('Trash emptied', 'success');
            setRefreshTrigger(prev => prev + 1);
        } catch (error) {
            console.error('Failed to empty trash:', error);
            addToast('Failed to empty trash', 'error');
        } finally {
            setEmptying(false);
        }
    };

    const handleDragEnter = (e: React.DragEvent) => {
        e.preventDefault();
        e.stopPropagation();
        dragCounterRef.current++;
        if (e.dataTransfer.items && e.dataTransfer.items.length > 0) {
            setIsDragging(true);
        }
    };

    const handleDragLeave = (e: React.DragEvent) => {
        e.preventDefault();
        e.stopPropagation();
        dragCounterRef.current--;
        if (dragCounterRef.current === 0) {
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

        if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
            if (manageFilesRef.current?.handleDroppedFiles) {
                manageFilesRef.current.handleDroppedFiles(e.dataTransfer.files);
            }
        }
    };

    if (loading) {
        return (
            <div className={styles.container}>
                <FullPageLoader />
            </div>
        );
    }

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
                        <span>Отпустите файлы для загрузки</span>
                    </div>
                </div>
            )}
            <ToolBar>
                <SearchBar />
                <div className={styles.container}>
                    <div className={styles.headerRow}>
                        <h2>Trash</h2>
                        <button
                            type="button"
                            className={styles.emptyTrashBtn}
                            onClick={handleEmptyTrash}
                            disabled={emptying}
                        >
                            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                <polyline points="3 6 5 6 21 6" />
                                <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
                            </svg>
                            <span>{emptying ? 'Emptying...' : 'Empty Trash'}</span>
                        </button>
                    </div>
                    <FileList
                        refreshTrigger={refreshTrigger}
                        mode="trash"
                    />
                </div>
                <ManageFiles ref={manageFilesRef} onFileUploaded={handleFileUploaded} />
            </ToolBar>
        </div>
    );
}
