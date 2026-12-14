import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { fileService } from '../../services/fileService';
import type { DuplicateGroup, FileMetadata } from '../../types/file';
import { useDialogA11y } from '../../hooks/useDialogA11y';
import { useToast } from '../../contexts/useToast';
import { emitStorageChanged } from '../../utils/storageEvents';
import styles from './duplicatesModal.module.scss';

export interface DuplicatesModalProps {
  isOpen: boolean;
  onClose: () => void;
  onCleaned?: () => void;
}

function pickDefaultKeepId(files: FileMetadata[]): string {
  if (files.length === 0) return '';
  let oldest = files[0];
  let oldestTime = new Date(oldest.created_at || oldest.updated_at || 0).getTime();
  for (let i = 1; i < files.length; i++) {
    const t = new Date(files[i].created_at || files[i].updated_at || 0).getTime();
    if (!Number.isNaN(t) && (Number.isNaN(oldestTime) || t < oldestTime)) {
      oldest = files[i];
      oldestTime = t;
    }
  }
  return oldest.id;
}

function getGroupFileSize(group: DuplicateGroup): number {
  return group.size || group.files[0]?.size || 0;
}

function getGroupReclaimableBytes(group: DuplicateGroup): number {
  if (typeof group.wasted_bytes === 'number' && group.wasted_bytes >= 0) {
    return group.wasted_bytes;
  }
  return Math.max(0, group.files.length - 1) * getGroupFileSize(group);
}

export function DuplicatesModal({ isOpen, onClose, onCleaned }: DuplicatesModalProps) {
  const [groups, setGroups] = useState<DuplicateGroup[]>([]);
  const [keepSelection, setKeepSelection] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busyHash, setBusyHash] = useState<string | null>(null);
  const [cleaningAll, setCleaningAll] = useState(false);
  const { addToast } = useToast();
  const titleId = useId();
  const modalRef = useRef<HTMLDivElement>(null);

  const loadDuplicates = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const res = await fileService.getDuplicates();
      const validGroups = (res.groups || []).filter(
        (g) => Array.isArray(g.files) && g.files.length > 1
      );
      setGroups(validGroups);

      const initialKeep: Record<string, string> = {};
      for (const group of validGroups) {
        initialKeep[group.sha256] = pickDefaultKeepId(group.files);
      }
      setKeepSelection(initialKeep);
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
        'Failed to scan for duplicate files';
      setError(msg);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (isOpen) {
      void loadDuplicates();
    } else {
      setGroups([]);
      setKeepSelection({});
      setError(null);
      setBusyHash(null);
      setCleaningAll(false);
    }
  }, [isOpen, loadDuplicates]);

  const isBusy = busyHash !== null || cleaningAll;

  useDialogA11y({
    isOpen,
    containerRef: modalRef,
    onClose,
    closeOnEscape: !isBusy,
  });

  const totalReclaimableBytes = useMemo(
    () => groups.reduce((sum, group) => sum + getGroupReclaimableBytes(group), 0),
    [groups]
  );

  if (!isOpen) return null;

  const handleCleanGroup = async (group: DuplicateGroup) => {
    if (isBusy) return;
    const keepId = keepSelection[group.sha256] || group.files[0]?.id;
    const extraIds = group.files.filter((f) => f.id !== keepId).map((f) => f.id);
    if (extraIds.length === 0) return;

    try {
      setBusyHash(group.sha256);
      await fileService.batchAction('delete', extraIds);
      emitStorageChanged();
      const reclaimed = extraIds.length * getGroupFileSize(group);
      setGroups((prev) => prev.filter((g) => g.sha256 !== group.sha256));
      addToast(
        `Moved ${extraIds.length} duplicate ${extraIds.length === 1 ? 'file' : 'files'} to Trash (${fileService.formatFileSize(reclaimed)} reclaimable)`,
        'success'
      );
      onCleaned?.();
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
        'Failed to move duplicates to Trash';
      addToast(msg, 'error');
    } finally {
      setBusyHash(null);
    }
  };

  const handleCleanAll = async () => {
    if (isBusy || groups.length === 0) return;
    const extraIds: string[] = [];
    for (const group of groups) {
      const keepId = keepSelection[group.sha256] || group.files[0]?.id;
      for (const file of group.files) {
        if (file.id !== keepId) {
          extraIds.push(file.id);
        }
      }
    }
    if (extraIds.length === 0) return;

    try {
      setCleaningAll(true);
      await fileService.batchAction('delete', extraIds);
      emitStorageChanged();
      const reclaimed = totalReclaimableBytes;
      setGroups([]);
      addToast(
        `Moved ${extraIds.length} duplicate ${extraIds.length === 1 ? 'file' : 'files'} to Trash (${fileService.formatFileSize(reclaimed)} reclaimable)`,
        'success'
      );
      onCleaned?.();
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
        'Failed to clean duplicate files';
      addToast(msg, 'error');
    } finally {
      setCleaningAll(false);
    }
  };

  return (
    <div
      className={styles.overlay}
      onClick={() => {
        if (!isBusy) onClose();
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
            <h2 id={titleId}>Duplicate files</h2>
            <p className={styles.subtitle}>
              Files with identical SHA-256 checksums. Select one copy to keep per group.
            </p>
          </div>
          <button
            type="button"
            className={styles.closeBtn}
            onClick={onClose}
            disabled={isBusy}
            aria-label="Close"
          >
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
              <path d="M18 6L6 18M6 6L18 18" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </button>
        </div>

        {!loading && !error && groups.length > 0 && (
          <div className={styles.summaryBar}>
            <div className={styles.summaryText}>
              <span>
                <strong>{groups.length}</strong> duplicate{' '}
                {groups.length === 1 ? 'group' : 'groups'}
              </span>
              <span className={styles.summaryDot}>·</span>
              <span>
                <span className={styles.reclaimMono}>
                  {fileService.formatFileSize(totalReclaimableBytes)}
                </span>{' '}
                reclaimable
              </span>
            </div>

            {groups.length > 1 && (
              <button
                type="button"
                className={styles.cleanAllBtn}
                onClick={() => void handleCleanAll()}
                disabled={isBusy}
              >
                {cleaningAll ? 'Moving to Trash…' : 'Trash all extras'}
              </button>
            )}
          </div>
        )}

        <div className={styles.body}>
          {loading ? (
            <div className={styles.stateBox}>
              <span className={styles.spinner} aria-hidden="true" />
              <span>Scanning for duplicate files…</span>
            </div>
          ) : error ? (
            <div className={styles.errorBox}>
              <span>{error}</span>
              <button
                type="button"
                className={styles.retryBtn}
                onClick={() => void loadDuplicates()}
              >
                Retry
              </button>
            </div>
          ) : groups.length === 0 ? (
            <div className={styles.stateBox}>
              <div className={styles.emptyIcon} aria-hidden="true">
                <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
                  <polyline points="22 4 12 14.01 9 11.01" />
                </svg>
              </div>
              <p>No duplicate files found</p>
              <span>Every file in your storage has a unique SHA-256 checksum.</span>
            </div>
          ) : (
            groups.map((group) => {
              const keepId = keepSelection[group.sha256] || group.files[0]?.id;
              const extraCount = Math.max(0, group.files.length - 1);
              const fileSize = getGroupFileSize(group);
              const groupReclaimable = getGroupReclaimableBytes(group);
              const isThisBusy = busyHash === group.sha256;

              return (
                <section key={group.sha256} className={styles.groupCard}>
                  <div className={styles.groupHeader}>
                    <div className={styles.groupMeta}>
                      <code className={styles.shaPill} title={group.sha256}>
                        sha256:{group.sha256.slice(0, 12)}
                      </code>
                      <span className={styles.groupStats}>
                        {group.files.length} copies · {fileService.formatFileSize(fileSize)} each ·{' '}
                        {fileService.formatFileSize(groupReclaimable)} reclaimable
                      </span>
                    </div>

                    <button
                      type="button"
                      className={styles.trashGroupBtn}
                      onClick={() => void handleCleanGroup(group)}
                      disabled={isBusy}
                    >
                      {isThisBusy
                        ? 'Moving…'
                        : `Trash ${extraCount} ${extraCount === 1 ? 'duplicate' : 'duplicates'}`}
                    </button>
                  </div>

                  <div className={styles.fileRows}>
                    {group.files.map((file) => {
                      const isKept = file.id === keepId;
                      const formattedDate = new Date(
                        file.updated_at || file.created_at
                      ).toLocaleString();
                      return (
                        <label
                          key={file.id}
                          className={`${styles.fileRow} ${isKept ? styles.keptRow : ''}`}
                        >
                          <input
                            type="radio"
                            name={`dup-keep-${group.sha256}`}
                            checked={isKept}
                            disabled={isBusy}
                            onChange={() =>
                              setKeepSelection((prev) => ({
                                ...prev,
                                [group.sha256]: file.id,
                              }))
                            }
                            className={styles.radioInput}
                          />
                          <div className={styles.fileDetails}>
                            <span className={styles.fileName} title={file.original_name}>
                              {file.original_name}
                            </span>
                            <div className={styles.fileSub}>
                              <code className={styles.filePath} title={file.virtual_path || '/'}>
                                {file.virtual_path || '/'}
                              </code>
                              <span>·</span>
                              <span className={styles.fileDate}>{formattedDate}</span>
                            </div>
                          </div>
                          <span className={isKept ? styles.keepBadge : styles.trashBadge}>
                            {isKept ? 'Keep' : 'Trash'}
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </section>
              );
            })
          )}
        </div>

        <div className={styles.footer}>
          <span className={styles.footerHint}>
            Removed copies are moved to Trash and can be restored anytime.
          </span>
          <button
            type="button"
            className={styles.doneBtn}
            onClick={onClose}
            disabled={isBusy}
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
}

export default DuplicatesModal;
