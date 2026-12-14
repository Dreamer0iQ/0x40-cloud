import { useCallback, useState, useRef } from 'react';
import styles from './dashboard.module.scss';
import ManageFiles, { type ManageFilesHandle } from '../../elements/manageFiles/manageFiles';
import Recommendations from '../../elements/recommendations/recommendations';
import StorageWidget from '../../elements/StorageWidget/StorageWidget';
import { useClipboardUpload } from '../../hooks/useClipboardUpload';
import { useAuth } from '../../contexts/useAuth';

export default function Dashboard() {
    const { loading: authLoading } = useAuth();
    const [refreshTrigger, setRefreshTrigger] = useState(0);
    const [isDragging, setIsDragging] = useState(false);
    const dragCounterRef = useRef(0);
    const manageFilesRef = useRef<ManageFilesHandle | null>(null);

    const handleFileUploaded = useCallback(() => {
        setRefreshTrigger(prev => prev + 1);
    }, []);

    useClipboardUpload({
        currentPath: '/',
        onUploaded: handleFileUploaded,
        enabled: !authLoading,
    });

    const hasOpenDialog = () =>
        typeof document !== 'undefined' &&
        Boolean(document.querySelector('[role="dialog"], [role="alertdialog"]'));

    const handleDragEnter = (e: React.DragEvent) => {
        if (hasOpenDialog()) return;
        e.preventDefault();
        e.stopPropagation();
        if (authLoading) return;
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
        if (authLoading) return;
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

        if (authLoading) return;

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
                <h1 className="srOnly">Dashboard</h1>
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
            </div>
            <ManageFiles ref={manageFilesRef} onFileUploaded={handleFileUploaded} />
        </div>
    );
}
