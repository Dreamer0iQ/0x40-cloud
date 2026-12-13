import { useEffect, useState, useRef } from 'react';
import { authService } from '../../services/authService';
import styles from './dashboard.module.scss';
import ToolBar from '../../elements/toolBar/toolbar';
import SearchBar from '../../elements/searchBar/searchbar';
import ManageFiles, { type ManageFilesHandle } from '../../elements/manageFiles/manageFiles';
import Recommendations from '../../elements/recommendations/recommendations';
import FullPageLoader from '../../elements/FullPageLoader/FullPageLoader';
import StorageWidget from '../../elements/StorageWidget/StorageWidget';
import { useClipboardUpload } from '../../hooks/useClipboardUpload';

interface DashboardProps {
    onLogout: () => void;
}

export default function Dashboard({ onLogout }: DashboardProps) {
    const [loading, setLoading] = useState(true);
    const [refreshTrigger, setRefreshTrigger] = useState(0);
    const [isDragging, setIsDragging] = useState(false);
    const dragCounterRef = useRef(0);
    const manageFilesRef = useRef<ManageFilesHandle | null>(null);

    useEffect(() => {
        loadUser();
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
        currentPath: '/',
        onUploaded: handleFileUploaded,
        enabled: !loading,
    });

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
                            <div style={{ marginBottom: '24px' }}>
                                <StorageWidget
                                    refreshTrigger={refreshTrigger}
                                    onStorageChanged={handleFileUploaded}
                                />
                            </div>

                            <Recommendations
                                title="Recent files"
                                type="recent"
                                refreshTrigger={refreshTrigger}
                                limit={4}
                            />

                            <Recommendations
                                title="Suggested for you"
                                type="suggested"
                                refreshTrigger={refreshTrigger}
                                limit={4}
                            />
                        </>
                    )}
                </div>
                <ManageFiles ref={manageFilesRef} onFileUploaded={handleFileUploaded} />
            </ToolBar>
        </div>
    );
}
