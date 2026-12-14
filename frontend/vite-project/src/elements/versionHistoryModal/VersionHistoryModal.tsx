import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { fileService } from '../../services/fileService';
import type { FileMetadata, FileVersion, FileVersionsResponse } from '../../types/file';
import { useDialogA11y } from '../../hooks/useDialogA11y';
import { useToast } from '../../contexts/useToast';
import { useConfirm } from '../../contexts/confirmContext';
import { emitStorageChanged } from '../../utils/storageEvents';
import styles from './versionHistoryModal.module.scss';

interface VersionHistoryModalProps {
    isOpen: boolean;
    onClose: () => void;
    file: FileMetadata | null;
    onRestored?: () => void;
}

function buildVersionFilename(originalName: string, versionNumber: number): string {
    const dotIdx = originalName.lastIndexOf('.');
    if (dotIdx > 0 && dotIdx < originalName.length - 1) {
        return `${originalName.slice(0, dotIdx)}-v${versionNumber}${originalName.slice(dotIdx)}`;
    }
    return `${originalName}-v${versionNumber}`;
}

function shortHash(sha256?: string): string {
    if (!sha256) return '—';
    return sha256.slice(0, 12);
}

export default function VersionHistoryModal({
    isOpen,
    onClose,
    file,
    onRestored,
}: VersionHistoryModalProps) {
    const [data, setData] = useState<FileVersionsResponse | null>(null);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [busyVersionId, setBusyVersionId] = useState<string | null>(null);
    const { addToast } = useToast();
    const confirm = useConfirm();
    const modalRef = useRef<HTMLDivElement>(null);
    const titleId = useId();

    const loadVersions = useCallback(async (fileId: string) => {
        try {
            setLoading(true);
            setError(null);
            const res = await fileService.listVersions(fileId);
            setData({
                ...res,
                versions: res.versions || [],
            });
        } catch (err: unknown) {
            console.error('Failed to load file versions:', err);
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Failed to load version history';
            setError(msg);
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => {
        if (isOpen && file) {
            void loadVersions(file.id);
        } else if (!isOpen) {
            setData(null);
            setError(null);
            setBusyVersionId(null);
        }
    }, [isOpen, file, loadVersions]);

    useDialogA11y({
        isOpen: isOpen && Boolean(file),
        containerRef: modalRef,
        onClose,
        closeOnEscape: busyVersionId === null,
    });

    if (!isOpen || !file) return null;

    const current = data?.current;
    const versions = data?.versions || [];

    const handleDownload = (version: FileVersion) => {
        const baseName = current?.original_name || file.original_name;
        fileService.downloadVersion(
            file.id,
            version.id,
            buildVersionFilename(baseName, version.version_number)
        );
    };

    const handleRestore = async (version: FileVersion) => {
        const confirmed = await confirm({
            title: `Restore snapshot v${version.version_number}?`,
            message: `Restore v${version.version_number} of "${file.original_name}"? The current version will be preserved as a new snapshot.`,
            confirmLabel: 'Restore',
        });
        if (!confirmed) {
            return;
        }
        try {
            setBusyVersionId(version.id);
            await fileService.restoreVersion(file.id, version.id);
            emitStorageChanged();
            addToast(`Restored "${file.original_name}" to v${version.version_number}`, 'success');
            onRestored?.();
            await loadVersions(file.id);
        } catch (err: unknown) {
            console.error('Failed to restore version:', err);
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Failed to restore version';
            addToast(msg, 'error');
        } finally {
            setBusyVersionId(null);
        }
    };

    const handleDelete = async (version: FileVersion) => {
        const confirmed = await confirm({
            title: `Delete snapshot v${version.version_number}?`,
            message: `Permanently delete snapshot v${version.version_number} of "${file.original_name}"? This action cannot be undone.`,
            confirmLabel: 'Delete',
            danger: true,
        });
        if (!confirmed) {
            return;
        }
        try {
            setBusyVersionId(version.id);
            await fileService.deleteVersion(file.id, version.id);
            emitStorageChanged();
            setData((prev) =>
                prev ? { ...prev, versions: prev.versions.filter((v) => v.id !== version.id) } : prev
            );
            addToast(`Deleted snapshot v${version.version_number}`, 'success');
        } catch (err: unknown) {
            console.error('Failed to delete version:', err);
            const msg =
                (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
                'Failed to delete snapshot';
            addToast(msg, 'error');
        } finally {
            setBusyVersionId(null);
        }
    };

    return (
        <div
            className={styles.overlay}
            onClick={() => {
                if (busyVersionId === null) onClose();
            }}
            role="presentation"
        >
            <div
                ref={modalRef}
                className={styles.modal}
                role="dialog"
                aria-modal="true"
                aria-labelledby={titleId}
                onClick={(e) => e.stopPropagation()}
            >
                <div className={styles.header}>
                    <div className={styles.titleWrap}>
                        <h2 id={titleId}>Version history</h2>
                        <p className={styles.subtitle} title={file.original_name}>
                            {file.original_name}
                        </p>
                    </div>
                    <button
                        type="button"
                        className={styles.closeButton}
                        onClick={onClose}
                        disabled={busyVersionId !== null}
                        aria-label="Close"
                    >
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
                            <path d="M18 6L6 18M6 6L18 18" strokeLinecap="round" strokeLinejoin="round" />
                        </svg>
                    </button>
                </div>

                <div className={styles.currentBox}>
                    <div className={styles.currentTop}>
                        <span className={styles.currentStatus}>
                            <span className={styles.currentDot} aria-hidden="true" />
                            <span>Current</span>
                        </span>
                        <span className={styles.currentDate}>
                            Updated {new Date(current?.updated_at || file.updated_at).toLocaleString()}
                        </span>
                    </div>
                    <div className={styles.currentMeta}>
                        <span className={styles.monoSize}>
                            {fileService.formatFileSize(current?.size ?? file.size)}
                        </span>
                        <span className={styles.dot}>·</span>
                        <code className={styles.sha} title={current?.sha256 || file.sha256}>
                            sha256:{shortHash(current?.sha256 || file.sha256)}
                        </code>
                    </div>
                </div>

                <div className={styles.sectionHeader}>
                    <span>Snapshots ({versions.length})</span>
                    <span className={styles.sectionHint}>Copy-on-Write</span>
                </div>

                <div className={styles.listArea}>
                    {loading ? (
                        <div className={styles.stateBox}>Loading version history...</div>
                    ) : error ? (
                        <div className={styles.errorBox}>
                            <span>{error}</span>
                            <button
                                type="button"
                                className={styles.retryBtn}
                                onClick={() => void loadVersions(file.id)}
                            >
                                Retry
                            </button>
                        </div>
                    ) : versions.length === 0 ? (
                        <div className={styles.stateBox}>
                            <p>No previous snapshots yet</p>
                            <span>Overwriting this file automatically preserves prior versions here.</span>
                        </div>
                    ) : (
                        <div className={styles.versionList}>
                            {versions.map((version) => {
                                const isBusy = busyVersionId !== null;
                                const isThisBusy = busyVersionId === version.id;
                                return (
                                    <div key={version.id} className={styles.versionRow}>
                                        <div className={styles.versionInfo}>
                                            <div className={styles.versionTop}>
                                                <span className={styles.versionBadge}>
                                                    v{version.version_number}
                                                </span>
                                                <span className={styles.versionDate}>
                                                    {new Date(version.created_at).toLocaleString()}
                                                </span>
                                            </div>
                                            <div className={styles.versionMeta}>
                                                <span className={styles.monoSize}>
                                                    {fileService.formatFileSize(version.size)}
                                                </span>
                                                <span className={styles.dot}>·</span>
                                                <code className={styles.sha} title={version.sha256}>
                                                    sha256:{shortHash(version.sha256)}
                                                </code>
                                            </div>
                                        </div>

                                        <div className={styles.versionActions}>
                                            <button
                                                type="button"
                                                className={styles.restoreBtn}
                                                onClick={() => void handleRestore(version)}
                                                disabled={isBusy}
                                            >
                                                {isThisBusy ? '...' : 'Restore'}
                                            </button>
                                            <button
                                                type="button"
                                                className={styles.actionBtn}
                                                onClick={() => handleDownload(version)}
                                                disabled={isBusy}
                                            >
                                                Download
                                            </button>
                                            <button
                                                type="button"
                                                className={styles.deleteBtn}
                                                onClick={() => void handleDelete(version)}
                                                disabled={isBusy}
                                            >
                                                Delete
                                            </button>
                                        </div>
                                    </div>
                                );
                            })}
                        </div>
                    )}
                </div>

                <div className={styles.footer}>
                    <button
                        type="button"
                        className={styles.doneBtn}
                        onClick={onClose}
                        disabled={busyVersionId !== null}
                    >
                        Close
                    </button>
                </div>
            </div>
        </div>
    );
}

