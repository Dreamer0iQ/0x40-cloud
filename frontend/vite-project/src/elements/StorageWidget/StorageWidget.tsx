import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import styles from './StorageWidget.module.scss';
import { fileService } from '../../services/fileService';
import { onStorageChanged } from '../../utils/storageEvents';
import type { StorageStats } from '../../types/file';

const DuplicatesModal = lazy(() => import('../duplicatesModal/DuplicatesModal'));

const STORAGE_EVENT_DEDUPE_MS = 150;

interface StorageWidgetProps {
    refreshTrigger?: number;
    onStorageChanged?: () => void;
}

export default function StorageWidget({ refreshTrigger, onStorageChanged: onStorageChangedProp }: StorageWidgetProps) {
    const [stats, setStats] = useState<StorageStats | null>(null);
    const [loading, setLoading] = useState(true);
    const [duplicatesOpen, setDuplicatesOpen] = useState(false);
    const navigate = useNavigate();

    const mountedRef = useRef(true);
    const hasLoadedOnceRef = useRef(false);
    const inFlightRef = useRef<Promise<void> | null>(null);
    const inFlightIdRef = useRef(0);
    const lastStorageEventAtRef = useRef(0);
    const lastRefreshTriggerAtRef = useRef(0);

    useEffect(() => {
        mountedRef.current = true;
        return () => {
            mountedRef.current = false;
        };
    }, []);

    const loadStats = useCallback(() => {
        if (inFlightRef.current) {
            return inFlightRef.current;
        }
        const reqId = ++inFlightIdRef.current;
        const req = (async () => {
            try {
                const data = await fileService.getStorageStats();
                if (mountedRef.current) {
                    setStats(data);
                }
            } catch (error) {
                console.error('Failed to load storage stats:', error);
            } finally {
                if (inFlightIdRef.current === reqId) {
                    inFlightRef.current = null;
                }
                if (mountedRef.current) {
                    setLoading(false);
                }
            }
        })();
        inFlightRef.current = req;
        return req;
    }, []);

    useEffect(() => {
        if (!hasLoadedOnceRef.current) {
            hasLoadedOnceRef.current = true;
            void loadStats();
            return;
        }
        if (
            inFlightRef.current ||
            Date.now() - lastStorageEventAtRef.current < STORAGE_EVENT_DEDUPE_MS
        ) {
            return;
        }
        lastRefreshTriggerAtRef.current = Date.now();
        void loadStats();
    }, [refreshTrigger, loadStats]);

    useEffect(() => {
        return onStorageChanged(() => {
            if (
                inFlightRef.current ||
                Date.now() - lastRefreshTriggerAtRef.current < STORAGE_EVENT_DEDUPE_MS
            ) {
                return;
            }
            lastStorageEventAtRef.current = Date.now();
            void loadStats();
        });
    }, [loadStats]);

    const formatSize = (bytes: number) => fileService.formatFileSize(bytes);

    if (loading) {
        return (
            <div className={styles.container}>
                <div className={styles.header}>
                    <h3>Storage</h3>
                </div>
                <div className={styles.loading}></div>
            </div>
        );
    }

    if (!stats) return null;

    const total = stats.total_used;
    const limit = stats.limit || 10 * 1024 * 1024 * 1024; // Fallback to 10GB if zero

    const segments = [
        { key: 'images', label: 'Images', size: stats.image_size, color: '#0061FF' },
        { key: 'videos', label: 'Videos', size: stats.video_size, color: '#38BDF8' },
        { key: 'audio', label: 'Audio', size: stats.audio_size || 0, color: '#D99B26' },
        { key: 'docs', label: 'Documents', size: stats.doc_size, color: '#30A46C' },
        { key: 'other', label: 'Other', size: stats.other_size, color: '#52525B' },
    ];

    const activeSegments = segments.filter(s => s.size > 0);
    const backendLabel = stats.storage_backend
        ? stats.storage_backend.toLowerCase() === 's3'
            ? 'S3'
            : 'Local'
        : null;

    return (
        <>
            <div className={styles.container}>
                <div className={styles.header}>
                    <div className={styles.titleRow}>
                        <h3>Storage</h3>
                        {backendLabel && (
                            <span className={styles.backendPill}>{backendLabel}</span>
                        )}
                    </div>
                    <div className={styles.usageText}>
                        <span>{formatSize(total)}</span> of <span>{formatSize(limit)}</span> used
                    </div>
                </div>

                <div className={styles.barContainer}>
                    {activeSegments.map(segment => (
                        <div
                            key={segment.key}
                            className={styles.segment}
                            style={{
                                width: `${Math.min(100, (segment.size / limit) * 100)}%`,
                                backgroundColor: segment.color
                            }}
                        />
                    ))}
                </div>

                {activeSegments.length > 0 && (
                    <div className={styles.legend}>
                        {activeSegments.map(segment => (
                            <div key={segment.key} className={styles.legendItem}>
                                <div className={styles.dot} style={{ backgroundColor: segment.color }} />
                                <span>{segment.label}</span>
                                <span className={styles.size}>{formatSize(segment.size)}</span>
                            </div>
                        ))}
                    </div>
                )}

                <div className={styles.footerMeta}>
                    {stats.trash_size > 0 && (
                        <button
                            type="button"
                            className={styles.trashAlertBtn}
                            onClick={() => navigate('/trash')}
                            title="Open Deleted files to free space"
                        >
                            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                <polyline points="3 6 5 6 21 6"></polyline>
                                <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
                            </svg>
                            <span>Trash</span>
                            <span className={styles.trashSize}>{formatSize(stats.trash_size)}</span>
                            <span className={styles.metaHint}>· Clean up to free space</span>
                        </button>
                    )}

                    {stats.physical_total > 0 && (
                        <div className={styles.diskMeta}>
                            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                <path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"></path>
                                <polyline points="3.27 6.96 12 12.01 20.73 6.96"></polyline>
                                <line x1="12" y1="22.08" x2="12" y2="12"></line>
                            </svg>
                            <span>Server Disk</span>
                            <span className={styles.trashSize}>
                                {formatSize(stats.physical_total - stats.physical_free)} / {formatSize(stats.physical_total)}
                            </span>
                        </div>
                    )}

                    <button
                        type="button"
                        className={styles.duplicatesBtn}
                        onClick={() => setDuplicatesOpen(true)}
                    >
                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                            <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
                            <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
                        </svg>
                        <span>Find duplicates</span>
                    </button>
                </div>
            </div>

            {duplicatesOpen && (
                <Suspense fallback={null}>
                    <DuplicatesModal
                        isOpen={true}
                        onClose={() => setDuplicatesOpen(false)}
                        onCleaned={() => {
                            onStorageChangedProp?.();
                        }}
                    />
                </Suspense>
            )}
        </>
    );
}
