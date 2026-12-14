import { lazy, Suspense, useEffect, useRef, useState } from 'react';
import { fileService } from '../../services/fileService';
import type { FileMetadata } from '../../types/file';
import { useToast } from '../../contexts/useToast';
import { useDialogA11y } from '../../hooks/useDialogA11y';
import { posixShellQuote } from '../../utils/shellQuote';
import { copyTextToClipboard } from '../../utils/clipboard';
import styles from './fileInspector.module.scss';

const PQDecryptModal = lazy(() => import('../pqDecryptModal/PQDecryptModal'));

export interface FileInspectorProps {
  file: FileMetadata | null;
  onClose: () => void;
  onDownload?: (file: FileMetadata) => void;
  onShare?: (file: FileMetadata) => void;
  onOpenVersions?: (file: FileMetadata) => void;
  onToggleStar?: (file: FileMetadata) => void;
  onDelete?: (file: FileMetadata) => void;
  onDecryptInBrowser?: (file: FileMetadata) => void;
  isTrash?: boolean;
  hasActiveModal?: boolean;
}

function formatShortSha(sha256: string): string {
  if (sha256.length <= 18) return sha256;
  return `${sha256.slice(0, 10)}…${sha256.slice(-6)}`;
}

function formatStorageLabel(backend?: string): string {
  if (!backend || backend === 'local') return 'Local';
  if (backend.toLowerCase() === 's3') return 'S3';
  return backend;
}

function formatFileType(file: FileMetadata, isFolder: boolean): string {
  if (isFolder) return 'Folder';
  if (file.is_e2ee) return 'PQ Encrypted (0X40V2)';
  return file.mime_type || 'application/octet-stream';
}

function PreviewArtwork({
  file,
  isFolder,
  thumbError,
  onThumbError,
}: {
  file: FileMetadata;
  isFolder: boolean;
  thumbError: boolean;
  onThumbError: () => void;
}) {
  if (file.is_e2ee) {
    return (
      <>
        <div className={`${styles.previewIcon} ${styles.e2eeIcon}`} aria-hidden="true">
          <svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
            <path d="M7 11V7a5 5 0 0 1 10 0v4" />
          </svg>
        </div>
        <span className={styles.previewTag}>0X40V2 · PQ-E2EE</span>
      </>
    );
  }

  if (isFolder) {
    return (
      <div className={`${styles.previewIcon} ${styles.folderBlue}`} aria-hidden="true">
        <svg width="48" height="48" viewBox="0 0 24 24" fill="currentColor" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
          <path d="M2.5 6.5A2.5 2.5 0 0 1 5 4h4.172a2 2 0 0 1 1.414.586l1.328 1.328A1 1 0 0 0 12.621 6.2H19a2.5 2.5 0 0 1 2.5 2.5v8.8A2.5 2.5 0 0 1 19 20H5a2.5 2.5 0 0 1-2.5-2.5v-11Z" />
        </svg>
      </div>
    );
  }

  if (file.has_thumbnail && !thumbError) {
    return (
      <img
        src={fileService.getThumbnailUrl(file.id)}
        alt={file.original_name}
        className={styles.thumbImg}
        onError={onThumbError}
      />
    );
  }

  const mime = (file.mime_type || '').toLowerCase();
  if (mime.startsWith('audio/')) {
    return (
      <div className={styles.previewIcon} aria-hidden="true">
        <svg width="38" height="38" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M9 18V5l12-2v13" />
          <circle cx="6" cy="18" r="3" />
          <circle cx="18" cy="16" r="3" />
        </svg>
      </div>
    );
  }

  if (mime.startsWith('video/')) {
    return (
      <div className={styles.previewIcon} aria-hidden="true">
        <svg width="38" height="38" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <rect x="2" y="4" width="20" height="16" rx="2" />
          <polygon points="10 9 16 12 10 15 10 9" fill="currentColor" />
        </svg>
      </div>
    );
  }

  if (mime.startsWith('image/')) {
    return (
      <div className={styles.previewIcon} aria-hidden="true">
        <svg width="38" height="38" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <rect x="3" y="3" width="18" height="18" rx="2" ry="2" />
          <circle cx="8.5" cy="8.5" r="1.5" />
          <polyline points="21 15 16 10 5 21" />
        </svg>
      </div>
    );
  }

  return (
    <div className={styles.previewIcon} aria-hidden="true">
      <svg width="38" height="38" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" />
        <polyline points="13 2 13 9 20 9" />
      </svg>
    </div>
  );
}

export function FileInspector({
  file,
  onClose,
  onDownload,
  onShare,
  onOpenVersions,
  onToggleStar,
  onDelete,
  onDecryptInBrowser,
  isTrash = false,
  hasActiveModal = false,
}: FileInspectorProps) {
  const [thumbError, setThumbError] = useState(false);
  const [copiedField, setCopiedField] = useState<'sha256' | 'cli' | null>(null);
  const [versionCount, setVersionCount] = useState<number | null>(null);
  const [versionsLoading, setVersionsLoading] = useState(false);
  const [localDecryptOpen, setLocalDecryptOpen] = useState(false);
  const [isMobileModal, setIsMobileModal] = useState<boolean>(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return false;
    }
    return window.matchMedia('(max-width: 900px)').matches;
  });
  const copyTimerRef = useRef<number | null>(null);
  const drawerRef = useRef<HTMLElement>(null);
  const { addToast } = useToast();

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return;
    }
    const mq = window.matchMedia('(max-width: 900px)');
    const handleChange = (e: MediaQueryListEvent) => setIsMobileModal(e.matches);
    setIsMobileModal(mq.matches);
    mq.addEventListener('change', handleChange);
    return () => mq.removeEventListener('change', handleChange);
  }, []);

  useDialogA11y({
    isOpen: Boolean(file) && isMobileModal,
    containerRef: drawerRef,
    onClose,
    disabled: hasActiveModal || localDecryptOpen,
  });

  const fileId = file?.id ?? null;
  const isFolder = file?.mime_type === 'inode/directory';
  const isE2ee = Boolean(file?.is_e2ee);

  useEffect(() => {
    setThumbError(false);
    setCopiedField(null);
    setLocalDecryptOpen(false);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
  }, [fileId]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (!fileId || isFolder || isE2ee) {
      setVersionCount(null);
      setVersionsLoading(false);
      return;
    }

    let cancelled = false;
    setVersionsLoading(true);
    setVersionCount(null);

    fileService
      .listVersions(fileId)
      .then((res) => {
        if (!cancelled) {
          setVersionCount(Array.isArray(res.versions) ? res.versions.length : 0);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setVersionCount(null);
        }
      })
      .finally(() => {
        if (!cancelled) {
          setVersionsLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [fileId, isFolder, isE2ee]);

  useEffect(() => {
    if (!file || hasActiveModal || localDecryptOpen || isMobileModal) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.defaultPrevented) return;
      if (document.querySelector('[role="dialog"], [role="alertdialog"], [role="menu"]')) {
        return;
      }
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [file, hasActiveModal, localDecryptOpen, isMobileModal, onClose]);

  if (!file) return null;

  const handleCopy = async (value: string, field: 'sha256' | 'cli', toastMessage: string) => {
    const ok = await copyTextToClipboard(value);
    if (!ok) {
      addToast('Failed to copy to clipboard', 'error');
      return;
    }
    setCopiedField(field);
    addToast(toastMessage, 'success');
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      setCopiedField(null);
      copyTimerRef.current = null;
    }, 2000);
  };

  const cleanPlainName =
    (file.original_name.endsWith('.0x40enc')
      ? file.original_name.slice(0, -'.0x40enc'.length)
      : file.original_name) || 'decrypted.bin';
  const encryptedFilename = file.original_name.endsWith('.0x40enc')
    ? file.original_name
    : `${file.original_name}.0x40enc`;
  const decryptCommand = [
    '0x40 decrypt',
    `--key ${posixShellQuote('recovery-kit.txt')}`,
    ...(file.object_key ? [`--object-key ${posixShellQuote(file.object_key)}`] : []),
    posixShellQuote(encryptedFilename),
    posixShellQuote(cleanPlainName),
  ].join(' ');

  const modifiedText = new Date(file.updated_at || file.created_at).toLocaleString();
  const showQuickActions = Boolean(
    onDownload || onShare || (onOpenVersions && !isFolder && !isE2ee) || onToggleStar
  );

  const versionSummary = versionsLoading
    ? 'Checking snapshots…'
    : versionCount === null
      ? 'Copy-on-Write snapshots'
      : versionCount === 0
        ? 'No previous snapshots'
        : `${versionCount} ${versionCount === 1 ? 'snapshot' : 'snapshots'}`;

  return (
    <>
      <div className={styles.mobileBackdrop} onClick={onClose} aria-hidden="true" />
      <aside
        ref={drawerRef}
        className={styles.drawer}
        role={isMobileModal ? 'dialog' : undefined}
        aria-modal={isMobileModal ? 'true' : undefined}
        aria-label="File details"
      >
        <div className={styles.header}>
          <div className={styles.headerTitleWrap}>
            <h2 className={styles.filename} title={file.original_name}>
              {file.original_name}
            </h2>
            <span className={styles.headerSub}>
              {isFolder ? 'Folder' : fileService.formatFileSize(file.size)}
            </span>
          </div>
          <button
            type="button"
            className={styles.closeBtn}
            onClick={onClose}
            aria-label="Close inspector"
          >
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
              <path d="M18 6L6 18M6 6L18 18" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </button>
        </div>

        <div className={styles.scrollBody}>
          <div className={styles.previewBox}>
            <PreviewArtwork
              file={file}
              isFolder={isFolder}
              thumbError={thumbError}
              onThumbError={() => setThumbError(true)}
            />
          </div>

          {showQuickActions && (
            <div className={styles.actionRow}>
              {onDownload && (
                <button
                  type="button"
                  className={styles.actionBtn}
                  onClick={() => onDownload(file)}
                  title={isFolder ? 'Download ZIP' : 'Download'}
                >
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                    <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                    <polyline points="7 10 12 15 17 10" />
                    <line x1="12" y1="15" x2="12" y2="3" />
                  </svg>
                  <span>Download</span>
                </button>
              )}

              {onShare && (
                <button
                  type="button"
                  className={styles.actionBtn}
                  onClick={() => onShare(file)}
                  title="Share"
                >
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                    <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" />
                    <polyline points="15 3 21 3 21 9" />
                    <line x1="10" y1="14" x2="21" y2="3" />
                  </svg>
                  <span>Share</span>
                </button>
              )}

              {onOpenVersions && !isFolder && !isE2ee && (
                <button
                  type="button"
                  className={styles.actionBtn}
                  onClick={() => onOpenVersions(file)}
                  title="Version history"
                >
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                    <circle cx="12" cy="12" r="9" />
                    <polyline points="12 7 12 12 15 15" />
                  </svg>
                  <span>Versions</span>
                </button>
              )}

              {onToggleStar && (
                <button
                  type="button"
                  className={`${styles.actionBtn} ${file.is_starred ? styles.starred : ''}`}
                  onClick={() => onToggleStar(file)}
                  title={file.is_starred ? 'Remove from starred' : 'Add to starred'}
                >
                  <svg
                    width="16"
                    height="16"
                    viewBox="0 0 24 24"
                    fill={file.is_starred ? 'currentColor' : 'none'}
                    stroke="currentColor"
                    strokeWidth="1.9"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    aria-hidden="true"
                  >
                    <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
                  </svg>
                  <span>{file.is_starred ? 'Starred' : 'Star'}</span>
                </button>
              )}
            </div>
          )}

          <section className={styles.section}>
            <h3 className={styles.sectionTitle}>Metadata</h3>
            <dl className={styles.metaList}>
              <div className={styles.metaRow}>
                <dt>Type</dt>
                <dd>{formatFileType(file, isFolder)}</dd>
              </div>
              <div className={styles.metaRow}>
                <dt>Size</dt>
                <dd className={styles.monoValue}>
                  {isFolder ? '—' : fileService.formatFileSize(file.size)}
                </dd>
              </div>
              <div className={styles.metaRow}>
                <dt>Location</dt>
                <dd className={styles.monoValue} title={file.virtual_path || '/'}>
                  {file.virtual_path || '/'}
                </dd>
              </div>
              <div className={styles.metaRow}>
                <dt>Modified</dt>
                <dd>{modifiedText}</dd>
              </div>
              <div className={styles.metaRow}>
                <dt>Storage</dt>
                <dd>
                  <span className={styles.storageBadge}>
                    {formatStorageLabel(file.storage_backend)}
                  </span>
                </dd>
              </div>
              {!isFolder && file.sha256 && (
                <div className={styles.metaRow}>
                  <dt>SHA-256</dt>
                  <dd>
                    <div className={styles.shaCell}>
                      <code className={styles.shaText} title={file.sha256}>
                        {formatShortSha(file.sha256)}
                      </code>
                      <button
                        type="button"
                        className={`${styles.copyTinyBtn} ${copiedField === 'sha256' ? styles.copied : ''}`}
                        onClick={() => void handleCopy(file.sha256, 'sha256', 'SHA-256 copied')}
                      >
                        {copiedField === 'sha256' ? 'Copied' : 'Copy'}
                      </button>
                    </div>
                  </dd>
                </div>
              )}
            </dl>
          </section>

          {isE2ee && (
            <section className={styles.pqCard} aria-label="Offline PQ Encryption">
              <div className={styles.pqHeader}>
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                </svg>
                <span>Offline PQ Encryption</span>
              </div>

              <dl className={styles.pqMeta}>
                <div className={styles.pqMetaRow}>
                  <dt>KEM Suite</dt>
                  <dd>X25519 + ML-KEM-768</dd>
                </div>
                <div className={styles.pqMetaRow}>
                  <dt>Fingerprint</dt>
                  <dd title={file.pq_key_fingerprint || ''}>
                    {file.pq_key_fingerprint || '—'}
                  </dd>
                </div>
              </dl>

              <button
                type="button"
                className={styles.decryptPrimaryBtn}
                onClick={() => {
                  if (onDecryptInBrowser) {
                    onDecryptInBrowser(file);
                  } else {
                    setLocalDecryptOpen(true);
                  }
                }}
              >
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                  <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                  <path d="M7 11V7a5 5 0 0 1 9.9-1" />
                </svg>
                <span>Decrypt in browser</span>
              </button>

              <div className={styles.cliBlock}>
                <pre className={styles.cliCode}>
                  <code>{decryptCommand}</code>
                </pre>
                <button
                  type="button"
                  className={`${styles.copyCmdBtn} ${copiedField === 'cli' ? styles.copied : ''}`}
                  onClick={() => void handleCopy(decryptCommand, 'cli', 'Decrypt CLI command copied')}
                >
                  {copiedField === 'cli' ? 'Copied CLI command' : 'Copy decrypt command'}
                </button>
              </div>
            </section>
          )}

          {!isE2ee && !isFolder && (
            <section className={styles.section}>
              <h3 className={styles.sectionTitle}>Version History</h3>
              <div className={styles.versionsCard}>
                <div className={styles.versionsInfo}>
                  <span className={styles.versionsTitle}>Snapshots</span>
                  <span className={styles.versionsCount}>{versionSummary}</span>
                </div>
                {onOpenVersions && (
                  <button
                    type="button"
                    className={styles.versionsBtn}
                    onClick={() => onOpenVersions(file)}
                  >
                    View snapshots
                  </button>
                )}
              </div>
            </section>
          )}
        </div>

        {onDelete && (
          <div className={styles.footer}>
            <button
              type="button"
              className={styles.deleteBtn}
              onClick={() => onDelete(file)}
            >
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <polyline points="3 6 5 6 21 6" />
                <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" />
                <path d="M10 11v6M14 11v6" />
                <path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2" />
              </svg>
              <span>{isTrash ? 'Delete Permanently' : 'Move to Trash'}</span>
            </button>
          </div>
        )}
      </aside>

      {localDecryptOpen && isE2ee && (
        <Suspense fallback={null}>
          <PQDecryptModal file={file} onClose={() => setLocalDecryptOpen(false)} />
        </Suspense>
      )}
    </>
  );
}

export default FileInspector;
