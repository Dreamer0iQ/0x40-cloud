import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
  type MouseEvent as ReactMouseEvent,
} from 'react';
import { useNavigate } from 'react-router-dom';
import type { FileMetadata } from '../../types/file';
import { fileService } from '../../services/fileService';
import { normalizePath } from '../../utils/pathUtils';
import styles from './fileList.module.scss';
import FilePreview, { getExtension, isStreamableFile } from '../filePreview/filePreview';
import { useToast } from '../../contexts/useToast';
import { useConfirm } from '../../contexts/confirmContext';
import DataPulseLoader from '../Logo/DataPulseLoader';
import ShareModal from '../shareModal/ShareModal';
import DropBoxModal from '../dropBoxModal/DropBoxModal';
import VersionHistoryModal from '../versionHistoryModal/VersionHistoryModal';
import MoveCopyModal from '../moveCopyModal/MoveCopyModal';
import FileInspector from '../fileInspector/FileInspector';
import PQDecryptModal from '../pqDecryptModal/PQDecryptModal';

interface FileListProps {
  refreshTrigger?: number;
  currentPath?: string;
  mode?: 'storage' | 'favourites' | 'trash';
  previewFileId?: string | null;
  onPreviewConsumed?: () => void;
}

interface ShareTarget {
  file?: FileMetadata | null;
  folderPath?: string | null;
  folderName?: string | null;
}

interface ContextMenuState {
  item: FileMetadata;
  x: number;
  y: number;
}

interface MoveCopyState {
  mode: 'move' | 'copy';
  ids: string[];
  itemLabel?: string;
}

type ViewMode = 'list' | 'grid';
type SortKey = 'name' | 'modified' | 'size';
type SortDir = 'asc' | 'desc';

const VIEW_MODE_STORAGE_KEY = '0x40_view_mode';
const ZERO_UUID = '00000000-0000-0000-0000-000000000000';
const IMAGE_THUMB_EXTS = new Set(['jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'bmp', 'avif']);

function hasValidId(item: FileMetadata): boolean {
  return Boolean(item.id && item.id !== ZERO_UUID);
}

function readStoredViewMode(): ViewMode {
  try {
    return localStorage.getItem(VIEW_MODE_STORAGE_KEY) === 'grid' ? 'grid' : 'list';
  } catch {
    return 'list';
  }
}

function formatShortDate(dateStr?: string): string {
  if (!dateStr) return '—';
  const d = new Date(dateStr);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
}

function getTimestamp(item: FileMetadata): number {
  const raw = item.updated_at || item.created_at;
  if (!raw) return 0;
  const ts = new Date(raw).getTime();
  return Number.isNaN(ts) ? 0 : ts;
}

function FileRowThumb({ file }: { file: FileMetadata }) {
  const [failed, setFailed] = useState(false);

  if (file.is_e2ee) {
    return (
      <div className={`${styles.fileIcon} ${styles.e2eeIcon}`}>
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
          <path d="M7 11V7a5 5 0 0 1 10 0v4" />
        </svg>
      </div>
    );
  }

  if (file.has_thumbnail && !failed) {
    return (
      <div className={`${styles.fileIcon} ${styles.thumbIcon}`}>
        <img
          src={fileService.getThumbnailUrl(file.id)}
          alt={file.original_name}
          loading="lazy"
          onError={() => setFailed(true)}
        />
      </div>
    );
  }

  const mime = (file.mime_type || '').toLowerCase();
  if (mime.startsWith('audio/')) {
    return (
      <div className={`${styles.fileIcon} ${styles.audioIcon}`}>
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <path d="M9 18V5l12-2v13" />
          <circle cx="6" cy="18" r="3" />
          <circle cx="18" cy="16" r="3" />
        </svg>
      </div>
    );
  }

  if (mime.startsWith('video/')) {
    return (
      <div className={`${styles.fileIcon} ${styles.videoIcon}`}>
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <polygon points="5 3 19 12 5 21 5 3" />
        </svg>
      </div>
    );
  }

  return (
    <div className={styles.fileIcon}>
      <svg width="24" height="24" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
        <path d="M13 2H6C5.46957 2 4.96086 2.21071 4.58579 2.58579C4.21071 2.96086 4 3.46957 4 4V20C4 20.5304 4.21071 21.0391 4.58579 21.4142C4.96086 21.7893 5.46957 22 6 22H18C18.5304 22 19.0391 21.7893 19.4142 21.4142C19.7893 21.0391 20 20.5304 20 20V9M13 2L20 9M13 2V9H20" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    </div>
  );
}

function GridCardMedia({ file }: { file: FileMetadata }) {
  const [thumbFailed, setThumbFailed] = useState(false);

  useEffect(() => {
    setThumbFailed(false);
  }, [file.id, file.has_thumbnail]);

  if (file.is_e2ee) {
    return (
      <div className={styles.gridPreviewArea}>
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
          <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
          <path d="M7 11V7a5 5 0 0 1 10 0v4" />
        </svg>
        <span className={styles.gridExtBadge}>E2EE</span>
      </div>
    );
  }

  const ext = getExtension(file.original_name);
  const mime = (file.mime_type || '').toLowerCase();
  const isWebImage = IMAGE_THUMB_EXTS.has(ext) || mime.startsWith('image/');
  const thumbSrc = file.has_thumbnail
    ? fileService.getThumbnailUrl(file.id)
    : isWebImage && file.size <= 10 * 1024 * 1024
      ? fileService.getStreamUrl(file.id)
      : null;

  if (thumbSrc && !thumbFailed) {
    return (
      <div className={`${styles.gridPreviewArea} ${styles.gridPreviewMedia}`}>
        <img
          src={thumbSrc}
          alt={file.original_name}
          loading="lazy"
          className={styles.gridThumbImg}
          onError={() => setThumbFailed(true)}
        />
      </div>
    );
  }

  const badge = (ext || 'FILE').toUpperCase();

  if (mime.startsWith('audio/')) {
    return (
      <div className={styles.gridPreviewArea}>
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
          <path d="M9 18V5l12-2v13" />
          <circle cx="6" cy="18" r="3" />
          <circle cx="18" cy="16" r="3" />
        </svg>
        <span className={styles.gridExtBadge}>{badge}</span>
      </div>
    );
  }

  if (mime.startsWith('video/')) {
    return (
      <div className={styles.gridPreviewArea}>
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
          <polygon points="5 3 19 12 5 21 5 3" />
        </svg>
        <span className={styles.gridExtBadge}>{badge}</span>
      </div>
    );
  }

  return (
    <div className={styles.gridPreviewArea}>
      <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
        <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
        <polyline points="14 2 14 8 20 8" />
        <line x1="8" y1="13" x2="16" y2="13" />
        <line x1="8" y1="17" x2="13" y2="17" />
      </svg>
      <span className={styles.gridExtBadge}>{badge}</span>
    </div>
  );
}

export default function FileList({
  refreshTrigger,
  currentPath = '/',
  mode = 'storage',
  previewFileId,
  onPreviewConsumed,
}: FileListProps) {
  const [files, setFiles] = useState<FileMetadata[]>([]);
  const [folders, setFolders] = useState<FileMetadata[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // View, sorting, focus, selection
  const [viewMode, setViewMode] = useState<ViewMode>(readStoredViewMode);
  const [sortKey, setSortKey] = useState<SortKey>('name');
  const [sortDir, setSortDir] = useState<SortDir>('asc');
  const [focusedKey, setFocusedKey] = useState<string | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [batchLoading, setBatchLoading] = useState(false);
  const [dragOverFolderKey, setDragOverFolderKey] = useState<string | null>(null);

  // Modals / overlays / inline actions
  const [renamingKey, setRenamingKey] = useState<string | null>(null);
  const [newFileName, setNewFileName] = useState('');
  const [previewFile, setPreviewFile] = useState<FileMetadata | null>(null);
  const [decryptFile, setDecryptFile] = useState<FileMetadata | null>(null);
  const [shareTarget, setShareTarget] = useState<ShareTarget | null>(null);
  const [dropBoxFolderPath, setDropBoxFolderPath] = useState<string | null>(null);
  const [historyFile, setHistoryFile] = useState<FileMetadata | null>(null);
  const [moveCopyState, setMoveCopyState] = useState<MoveCopyState | null>(null);
  const [inspectorKey, setInspectorKey] = useState<string | null>(null);
  const [contextMenu, setContextMenu] = useState<ContextMenuState | null>(null);
  const [menuPos, setMenuPos] = useState<{ left: number; top: number }>({ left: 0, top: 0 });

  const containerRef = useRef<HTMLDivElement>(null);
  const contextMenuRef = useRef<HTMLDivElement>(null);
  const selectAllRef = useRef<HTMLInputElement>(null);
  const lastSelectedIdRef = useRef<string | null>(null);
  const lastMouseShiftRef = useRef(false);
  const lastConsumedPreviewRef = useRef<string | null>(null);

  const navigate = useNavigate();
  const { addToast } = useToast();
  const confirm = useConfirm();

  const buildFolderPath = useCallback(
    (folder: FileMetadata) => {
      const base =
        folder.virtual_path && folder.virtual_path !== '/'
          ? normalizePath(folder.virtual_path)
          : normalizePath(currentPath);
      return normalizePath(
        base === '/' ? `/${folder.original_name}/` : `${base}${folder.original_name}/`
      );
    },
    [currentPath]
  );

  const getItemKey = useCallback(
    (item: FileMetadata) =>
      item.mime_type === 'inode/directory'
        ? `folder:${buildFolderPath(item)}`
        : `file:${item.id}`,
    [buildFolderPath]
  );

  const handleViewModeChange = (next: ViewMode) => {
    setViewMode(next);
    try {
      localStorage.setItem(VIEW_MODE_STORAGE_KEY, next);
    } catch {
      // ignore storage quota/privacy errors
    }
  };

  const handleSortClick = (key: SortKey) => {
    if (sortKey === key) {
      setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortKey(key);
      setSortDir(key === 'name' ? 'asc' : 'desc');
    }
  };

  const loadFiles = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);

      let pathFiles: FileMetadata[] = [];

      if (mode === 'favourites') {
        pathFiles = await fileService.getStarredFiles();
      } else if (mode === 'trash') {
        pathFiles = await fileService.getDeletedFiles();
      } else {
        const sanitizedPath = normalizePath(currentPath);
        pathFiles = await fileService.getFilesByPath(sanitizedPath);
      }

      const uniqueFoldersMap = new Map<string, FileMetadata>();
      const filesOnly: FileMetadata[] = [];

      pathFiles.forEach((file) => {
        if (file.mime_type === 'inode/directory') {
          const folderKey = buildFolderPath(file);
          if (!uniqueFoldersMap.has(folderKey)) {
            uniqueFoldersMap.set(folderKey, file);
          }
        } else {
          filesOnly.push(file);
        }
      });

      setFolders(Array.from(uniqueFoldersMap.values()));
      setFiles(filesOnly);
      setSelectedIds(new Set());
      lastSelectedIdRef.current = null;
      setPreviewFile((prev) => {
        if (!prev) return null;
        const refreshed = filesOnly.find((f) => f.id === prev.id);
        return refreshed ?? prev;
      });
    } catch (err) {
      console.error('Failed to load files:', err);
      setError('Failed to load files');
    } finally {
      setLoading(false);
    }
  }, [mode, currentPath, buildFolderPath]);

  useEffect(() => {
    void loadFiles();
  }, [refreshTrigger, loadFiles]);

  // Reset consumed preview tracker whenever query param clears
  useEffect(() => {
    if (!previewFileId) {
      lastConsumedPreviewRef.current = null;
    }
  }, [previewFileId]);

  // Auto-open preview from URL parameter (e.g., from search) and notify parent AFTER handling
  useEffect(() => {
    if (!previewFileId || loading || lastConsumedPreviewRef.current === previewFileId) return;
    const file = files.find((f) => f.id === previewFileId);
    if (!file) return;

    lastConsumedPreviewRef.current = previewFileId;
    if (file.is_e2ee) {
      setDecryptFile(file);
      setFocusedKey(`file:${file.id}`);
    } else {
      setPreviewFile(file);
      setFocusedKey(`file:${file.id}`);
    }
    onPreviewConsumed?.();
  }, [previewFileId, loading, files, onPreviewConsumed]);

  // Sorted folders & files (folders always grouped above files)
  const sortedFolders = useMemo(() => {
    const dir = sortDir === 'asc' ? 1 : -1;
    return [...folders].sort((a, b) => {
      if (sortKey === 'modified') {
        const diff = (getTimestamp(a) - getTimestamp(b)) * dir;
        if (diff !== 0) return diff;
      }
      const nameCmp = a.original_name.localeCompare(b.original_name, undefined, {
        numeric: true,
        sensitivity: 'base',
      });
      return sortKey === 'name' ? nameCmp * dir : nameCmp;
    });
  }, [folders, sortKey, sortDir]);

  const sortedFiles = useMemo(() => {
    const dir = sortDir === 'asc' ? 1 : -1;
    return [...files].sort((a, b) => {
      if (sortKey === 'modified') {
        const diff = (getTimestamp(a) - getTimestamp(b)) * dir;
        if (diff !== 0) return diff;
      } else if (sortKey === 'size') {
        const diff = ((a.size || 0) - (b.size || 0)) * dir;
        if (diff !== 0) return diff;
      }
      const nameCmp = a.original_name.localeCompare(b.original_name, undefined, {
        numeric: true,
        sensitivity: 'base',
      });
      return sortKey === 'name' ? nameCmp * dir : nameCmp;
    });
  }, [files, sortKey, sortDir]);

  const allItems = useMemo(
    () => [...sortedFolders, ...sortedFiles],
    [sortedFolders, sortedFiles]
  );

  const selectableIdList = useMemo(
    () => allItems.filter(hasValidId).map((item) => item.id),
    [allItems]
  );

  const focusedItem = useMemo(
    () => (focusedKey ? allItems.find((item) => getItemKey(item) === focusedKey) ?? null : null),
    [focusedKey, allItems, getItemKey]
  );

  const inspectorItem = useMemo(
    () => (inspectorKey ? allItems.find((item) => getItemKey(item) === inspectorKey) ?? null : null),
    [inspectorKey, allItems, getItemKey]
  );

  // Sync indeterminate state on header Select-All checkbox
  const allSelected =
    selectableIdList.length > 0 && selectedIds.size === selectableIdList.length;
  const someSelected = selectedIds.size > 0 && selectedIds.size < selectableIdList.length;

  useEffect(() => {
    if (selectAllRef.current) {
      selectAllRef.current.indeterminate = someSelected;
    }
  }, [someSelected]);

  // Smart viewport clamping for floating context menu
  useLayoutEffect(() => {
    if (!contextMenu) return;
    const margin = 8;
    const rect = contextMenuRef.current?.getBoundingClientRect();
    const menuW = rect?.width || 216;
    const menuH = rect?.height || 300;
    const left = Math.max(margin, Math.min(contextMenu.x, window.innerWidth - menuW - margin));
    const top = Math.max(margin, Math.min(contextMenu.y, window.innerHeight - menuH - margin));
    setMenuPos({ left, top });
  }, [contextMenu]);

  // Close context menu on outside click, scroll, resize, or Escape
  useEffect(() => {
    if (!contextMenu) return;

    const handleMouseDown = (e: MouseEvent) => {
      if (contextMenuRef.current && !contextMenuRef.current.contains(e.target as Node)) {
        setContextMenu(null);
      }
    };
    const handleScrollOrResize = () => setContextMenu(null);
    const handleMenuKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        setContextMenu(null);
        return;
      }
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        const buttons = contextMenuRef.current?.querySelectorAll<HTMLButtonElement>(
          'button[role="menuitem"]:not(:disabled)'
        );
        if (!buttons || buttons.length === 0) return;
        const idx = Array.from(buttons).indexOf(document.activeElement as HTMLButtonElement);
        const nextIdx =
          e.key === 'ArrowDown'
            ? idx < 0 || idx >= buttons.length - 1
              ? 0
              : idx + 1
            : idx <= 0
              ? buttons.length - 1
              : idx - 1;
        buttons[nextIdx]?.focus();
      }
    };

    window.addEventListener('mousedown', handleMouseDown);
    window.addEventListener('scroll', handleScrollOrResize, true);
    window.addEventListener('resize', handleScrollOrResize);
    window.addEventListener('keydown', handleMenuKeyDown);

    return () => {
      window.removeEventListener('mousedown', handleMouseDown);
      window.removeEventListener('scroll', handleScrollOrResize, true);
      window.removeEventListener('resize', handleScrollOrResize);
      window.removeEventListener('keydown', handleMenuKeyDown);
    };
  }, [contextMenu]);

  const toggleSelect = useCallback(
    (itemId: string, shiftKey = false) => {
      setSelectedIds((prev) => {
        const next = new Set(prev);
        if (shiftKey && lastSelectedIdRef.current && lastSelectedIdRef.current !== itemId) {
          const anchorIdx = selectableIdList.indexOf(lastSelectedIdRef.current);
          const targetIdx = selectableIdList.indexOf(itemId);
          if (anchorIdx >= 0 && targetIdx >= 0) {
            const start = Math.min(anchorIdx, targetIdx);
            const end = Math.max(anchorIdx, targetIdx);
            for (let i = start; i <= end; i++) {
              next.add(selectableIdList[i]);
            }
            return next;
          }
        }
        if (next.has(itemId)) {
          next.delete(itemId);
        } else {
          next.add(itemId);
        }
        return next;
      });
      lastSelectedIdRef.current = itemId;
    },
    [selectableIdList]
  );

  const handleCheckboxChange = (item: FileMetadata, e: ChangeEvent<HTMLInputElement>) => {
    e.stopPropagation();
    const useShift = lastMouseShiftRef.current;
    lastMouseShiftRef.current = false;
    setFocusedKey(getItemKey(item));
    toggleSelect(item.id, useShift);
  };

  const selectAllItems = useCallback(() => {
    if (selectedIds.size === selectableIdList.length) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(selectableIdList));
    }
  }, [selectedIds.size, selectableIdList]);

  const clearSelection = useCallback(() => {
    setSelectedIds(new Set());
    lastSelectedIdRef.current = null;
  }, []);

  const handleBatchDownload = async () => {
    const ids = Array.from(selectedIds);
    if (ids.length === 0) return;
    try {
      setBatchLoading(true);
      await fileService.batchDownload(ids);
      addToast(`Downloading ${ids.length} item${ids.length > 1 ? 's' : ''} as ZIP`, 'success');
    } catch (err) {
      console.error('Batch download failed:', err);
      addToast('Failed to download selected items', 'error');
    } finally {
      setBatchLoading(false);
    }
  };

  const handleBatchAction = useCallback(
    async (action: 'delete' | 'restore' | 'permanent_delete', explicitIds?: string[]) => {
      const ids = explicitIds ?? Array.from(selectedIds);
      if (ids.length === 0) return;

      if (action === 'permanent_delete') {
        const ok = await confirm({
          title: `Permanently delete ${ids.length} item${ids.length > 1 ? 's' : ''}?`,
          message:
            'Selected items and all of their snapshots will be permanently removed. This cannot be undone.',
          confirmLabel: 'Delete',
          danger: true,
        });
        if (!ok) return;
      }

      try {
        setBatchLoading(true);
        await fileService.batchAction(action, ids);
        await loadFiles();

        if (action === 'delete') {
          addToast(
            `Moved ${ids.length} item${ids.length > 1 ? 's' : ''} to trash`,
            'info',
            {
              duration: 7000,
              action: {
                label: 'Undo',
                onClick: async () => {
                  try {
                    await fileService.batchAction('restore', ids);
                    addToast(`Restored ${ids.length} item${ids.length > 1 ? 's' : ''}`, 'success');
                    await loadFiles();
                  } catch (restoreErr) {
                    console.error('Failed to undo batch delete:', restoreErr);
                    addToast('Failed to restore items', 'error');
                  }
                },
              },
            }
          );
        } else if (action === 'restore') {
          addToast(`Restored ${ids.length} item${ids.length > 1 ? 's' : ''}`, 'success');
        } else {
          addToast(`Permanently deleted ${ids.length} item${ids.length > 1 ? 's' : ''}`, 'success');
        }
      } catch (err) {
        console.error(`Batch ${action} failed:`, err);
        addToast('Batch action failed', 'error');
      } finally {
        setBatchLoading(false);
      }
    },
    [selectedIds, confirm, loadFiles, addToast]
  );

  const handleDownload = useCallback(
    async (file: FileMetadata) => {
      try {
        const downloadName =
          file.is_e2ee && !file.original_name.endsWith('.0x40enc')
            ? `${file.original_name}.0x40enc`
            : file.original_name;
        await fileService.downloadFile(file.id, downloadName);
      } catch (err) {
        console.error('Failed to download file:', err);
        addToast('Failed to download file', 'error');
      }
    },
    [addToast]
  );

  const handleDownloadFolder = useCallback(
    async (folder: FileMetadata) => {
      try {
        await fileService.downloadFolder(buildFolderPath(folder), folder.original_name);
      } catch (err) {
        console.error('Failed to download folder:', err);
        addToast('Failed to download folder', 'error');
      }
    },
    [buildFolderPath, addToast]
  );

  const handleShareFile = useCallback((file: FileMetadata) => {
    setShareTarget({ file });
  }, []);

  const handleShareFolder = useCallback(
    (folder: FileMetadata) => {
      setShareTarget({
        folderPath: buildFolderPath(folder),
        folderName: folder.original_name,
      });
    },
    [buildFolderPath]
  );

  const handleDelete = useCallback(
    async (item: FileMetadata) => {
      const isTrash = mode === 'trash';
      const isFolder = item.mime_type === 'inode/directory';

      if (isTrash) {
        const ok = await confirm({
          title: `Permanently delete "${item.original_name}"?`,
          message:
            'This file and all of its snapshots will be permanently removed. This cannot be undone.',
          confirmLabel: 'Delete',
          danger: true,
        });
        if (!ok) return;
      } else if (isFolder) {
        const ok = await confirm({
          title: `Delete folder "${item.original_name}"?`,
          message: `Delete "${item.original_name}" and move its contents to trash?`,
          confirmLabel: 'Delete',
          danger: true,
        });
        if (!ok) return;
      }

      try {
        if (isTrash) {
          await fileService.deleteFilePermanently(item.id);
          addToast(`Permanently deleted "${item.original_name}"`, 'success');
          await loadFiles();
        } else if (isFolder) {
          await fileService.deleteFolder(buildFolderPath(item));
          addToast(`Deleted folder "${item.original_name}"`, 'success');
          await loadFiles();
        } else {
          // Soft-delete executes immediately with an Undo toast action
          await fileService.deleteFile(item.id);
          await loadFiles();
          addToast(`Moved "${item.original_name}" to trash`, 'info', {
            duration: 7000,
            action: {
              label: 'Undo',
              onClick: async () => {
                try {
                  await fileService.restoreFile(item.id);
                  addToast(`Restored "${item.original_name}"`, 'success');
                  await loadFiles();
                } catch (restoreErr) {
                  console.error('Failed to undo delete:', restoreErr);
                  addToast(`Failed to restore "${item.original_name}"`, 'error');
                }
              },
            },
          });
        }
      } catch (err) {
        console.error('Failed to delete item:', err);
        addToast('Failed to delete item', 'error');
      }
    },
    [mode, confirm, buildFolderPath, addToast, loadFiles]
  );

  const handleRestore = useCallback(
    async (file: FileMetadata) => {
      try {
        await fileService.restoreFile(file.id);
        addToast(`Restored "${file.original_name}"`, 'success');
        await loadFiles();
      } catch (err) {
        console.error('Failed to restore file:', err);
        addToast('Failed to restore file', 'error');
      }
    },
    [addToast, loadFiles]
  );

  const handleRenameStart = useCallback(
    (item: FileMetadata) => {
      setRenamingKey(getItemKey(item));
      setNewFileName(item.original_name);
    },
    [getItemKey]
  );

  const handleRenameSubmit = useCallback(
    async (item: FileMetadata, isFolder: boolean) => {
      const trimmed = newFileName.trim();
      if (!trimmed) {
        addToast('Name cannot be empty', 'warning');
        return;
      }
      if (trimmed === item.original_name) {
        setRenamingKey(null);
        return;
      }

      try {
        if (isFolder) {
          await fileService.renameFolder(buildFolderPath(item), trimmed);
        } else {
          await fileService.renameFile(item.id, trimmed);
        }
        setRenamingKey(null);
        addToast(`Renamed to "${trimmed}"`, 'success');
        await loadFiles();
      } catch (err: unknown) {
        console.error('Failed to rename:', err);
        const msg =
          (err as { response?: { data?: { error?: string } } })?.response?.data?.error ||
          'Failed to rename';
        addToast(msg, 'error');
      }
    },
    [newFileName, addToast, buildFolderPath, loadFiles]
  );

  const handleRenameCancel = useCallback(() => {
    setRenamingKey(null);
    setNewFileName('');
  }, []);

  const toggleStarredItem = useCallback(
    async (item: FileMetadata) => {
      try {
        if (item.mime_type === 'inode/directory') {
          const folderPath = buildFolderPath(item);
          const result = await fileService.toggleStarredFolder(folderPath);
          const isStarred = result.is_starred;
          setFolders((prev) =>
            prev.map((f) =>
              buildFolderPath(f) === folderPath ? { ...f, is_starred: isStarred } : f
            )
          );
        } else {
          const result = await fileService.toggleStarred(item.id);
          const isStarred = result.is_starred;
          setFiles((prev) =>
            prev.map((f) => (f.id === item.id ? { ...f, is_starred: isStarred } : f))
          );
        }
      } catch (err) {
        console.error('Failed to toggle starred:', err);
        addToast('Failed to update starred status', 'error');
      }
    },
    [buildFolderPath, addToast]
  );

  const handleToggleStarred = (item: FileMetadata, event: ReactMouseEvent) => {
    event.stopPropagation();
    void toggleStarredItem(item);
  };

  const handleFolderClick = useCallback(
    (folder: FileMetadata) => {
      const newPath = buildFolderPath(folder);
      navigate(`/storage?path=${encodeURIComponent(newPath)}`);
    },
    [buildFolderPath, navigate]
  );

  const handlePreview = useCallback(
    async (file: FileMetadata) => {
      if (file.is_e2ee) {
        setDecryptFile(file);
        return;
      }
      // Video, audio, images, and PDFs stream natively with HTTP Range 206 - no size cap!
      if (!isStreamableFile(file.original_name, file.mime_type) && file.size > 25 * 1024 * 1024) {
        const shouldDownload = await confirm({
          title: 'File too large to preview',
          message: `"${file.original_name}" (${fileService.formatFileSize(file.size)}) exceeds the 25 MB document preview limit. Download instead?`,
          confirmLabel: 'Download',
        });
        if (shouldDownload) {
          void handleDownload(file);
        }
        return;
      }
      setPreviewFile(file);
    },
    [confirm, handleDownload]
  );

  const handleToggleInspectorForItem = useCallback(
    (item: FileMetadata) => {
      const key = getItemKey(item);
      setFocusedKey(key);
      setInspectorKey((prev) => (prev === key ? null : key));
    },
    [getItemKey]
  );

  const openContextMenuAt = useCallback(
    (item: FileMetadata, x: number, y: number) => {
      const key = getItemKey(item);
      setFocusedKey(key);
      setContextMenu({ item, x, y });
    },
    [getItemKey]
  );

  const handleRowContextMenu = (e: ReactMouseEvent, item: FileMetadata) => {
    if (renamingKey === getItemKey(item)) return;
    e.preventDefault();
    e.stopPropagation();
    openContextMenuAt(item, e.clientX, e.clientY);
  };

  const handleMoreButtonClick = (e: ReactMouseEvent<HTMLButtonElement>, item: FileMetadata) => {
    e.stopPropagation();
    const rect = e.currentTarget.getBoundingClientRect();
    openContextMenuAt(item, rect.right - 210, rect.bottom + 6);
  };

  const handleMoveCopyConfirm = async (targetPath: string) => {
    if (!moveCopyState) return;
    const { mode: opMode, ids, itemLabel } = moveCopyState;
    const label =
      ids.length === 1 && itemLabel
        ? `"${itemLabel}"`
        : `${ids.length} item${ids.length > 1 ? 's' : ''}`;

    if (opMode === 'move') {
      await fileService.batchAction('move', ids, targetPath);
      addToast(`Moved ${label} to ${targetPath}`, 'success');
    } else {
      await fileService.copyFiles(ids, targetPath);
      addToast(`Copied ${label} to ${targetPath}`, 'success');
    }

    setMoveCopyState(null);
    clearSelection();
    await loadFiles();
  };

  const handleDragStart = (e: DragEvent, file: FileMetadata) => {
    if (file.mime_type === 'inode/directory') {
      e.preventDefault();
      return;
    }
    e.dataTransfer.setData('application/json', JSON.stringify(file));
    e.dataTransfer.effectAllowed = 'move';
  };

  const handleDragOverFolder = (e: DragEvent, folderKey: string) => {
    e.preventDefault();
    e.dataTransfer.dropEffect = 'move';
    if (dragOverFolderKey !== folderKey) {
      setDragOverFolderKey(folderKey);
    }
  };

  const handleDragLeaveFolder = (e: DragEvent, folderKey: string) => {
    if (!e.currentTarget.contains(e.relatedTarget as Node | null) && dragOverFolderKey === folderKey) {
      setDragOverFolderKey(null);
    }
  };

  const handleDropOnFolder = async (e: DragEvent, targetFolder: FileMetadata) => {
    e.preventDefault();
    setDragOverFolderKey(null);
    const data = e.dataTransfer.getData('application/json');
    if (!data) return;

    try {
      const draggedFile: FileMetadata = JSON.parse(data);
      if (draggedFile.id === targetFolder.id) return;
      if (draggedFile.mime_type === 'inode/directory') return;

      const targetPath = buildFolderPath(targetFolder);
      await fileService.moveFile(draggedFile.id, targetPath);
      addToast(`Moved "${draggedFile.original_name}" to "${targetFolder.original_name}"`, 'success');
      await loadFiles();
    } catch (err) {
      console.error('Failed to move file:', err);
      addToast('Failed to move file', 'error');
    }
  };

  // Global keyboard navigation when no input/modal is open
  useEffect(() => {
    if (loading || allItems.length === 0) return;

    const handleKeyDown = (e: KeyboardEvent) => {
      // Suppress when any local modal/menu/rename is active
      if (
        previewFile ||
        decryptFile ||
        shareTarget ||
        dropBoxFolderPath ||
        historyFile ||
        moveCopyState ||
        renamingKey ||
        contextMenu
      ) {
        return;
      }

      // Suppress when an external dialog (confirm modal, upload modal, command palette) is open
      if (document.querySelector('[role="dialog"], [role="alertdialog"]')) {
        return;
      }

      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable)
      ) {
        return;
      }

      // Cmd/Ctrl+A — select all selectable items
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'a') {
        if (selectableIdList.length > 0) {
          e.preventDefault();
          setSelectedIds(new Set(selectableIdList));
        }
        return;
      }

      if (e.metaKey || e.ctrlKey || e.altKey) return;

      if (e.key === 'Escape') {
        if (inspectorKey) {
          e.preventDefault();
          setInspectorKey(null);
        }
        if (selectedIds.size > 0) {
          e.preventDefault();
          clearSelection();
        }
        return;
      }

      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        const curIdx = focusedKey
          ? allItems.findIndex((item) => getItemKey(item) === focusedKey)
          : -1;
        const nextIdx =
          e.key === 'ArrowDown'
            ? curIdx < 0
              ? 0
              : Math.min(allItems.length - 1, curIdx + 1)
            : curIdx < 0
              ? allItems.length - 1
              : Math.max(0, curIdx - 1);
        const nextItem = allItems[nextIdx];
        if (nextItem) {
          const nextKey = getItemKey(nextItem);
          setFocusedKey(nextKey);
          if (inspectorKey) {
            setInspectorKey(nextKey);
          }
          const el = containerRef.current?.querySelector<HTMLElement>(
            `[data-item-key="${CSS.escape(nextKey)}"]`
          );
          el?.scrollIntoView({ block: 'nearest' });
        }
        return;
      }

      const isInteractiveTarget =
        target &&
        (target.tagName === 'BUTTON' || target.tagName === 'A' || target.closest('button, a'));

      if (e.key === 'Enter' && focusedItem && !isInteractiveTarget) {
        e.preventDefault();
        if (focusedItem.mime_type === 'inode/directory') {
          handleFolderClick(focusedItem);
        } else {
          void handlePreview(focusedItem);
        }
        return;
      }

      if (e.key === ' ' && focusedItem && !isInteractiveTarget) {
        e.preventDefault();
        if (focusedItem.mime_type === 'inode/directory') {
          handleFolderClick(focusedItem);
        } else {
          void handlePreview(focusedItem);
        }
        return;
      }

      if (e.key === 'F2' && focusedItem && mode !== 'trash') {
        e.preventDefault();
        handleRenameStart(focusedItem);
        return;
      }

      if (e.key.toLowerCase() === 'i') {
        if (focusedItem) {
          e.preventDefault();
          handleToggleInspectorForItem(focusedItem);
        } else if (inspectorKey) {
          e.preventDefault();
          setInspectorKey(null);
        }
        return;
      }

      if ((e.key === 'Delete' || e.key === 'Backspace') && !isInteractiveTarget) {
        if (focusedItem) {
          e.preventDefault();
          void handleDelete(focusedItem);
        } else if (selectedIds.size > 0) {
          e.preventDefault();
          void handleBatchAction(mode === 'trash' ? 'permanent_delete' : 'delete');
        }
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [
    loading,
    allItems,
    previewFile,
    decryptFile,
    shareTarget,
    dropBoxFolderPath,
    historyFile,
    moveCopyState,
    renamingKey,
    contextMenu,
    selectableIdList,
    inspectorKey,
    selectedIds.size,
    focusedKey,
    focusedItem,
    mode,
    getItemKey,
    clearSelection,
    handleFolderClick,
    handlePreview,
    handleRenameStart,
    handleToggleInspectorForItem,
    handleDelete,
    handleBatchAction,
  ]);

  if (loading) {
    return (
      <div className={styles.fileList}>
        <div className={styles.loading}>
          <DataPulseLoader width={60} height={60} />
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className={styles.fileList}>
        <div className={styles.error}>{error}</div>
      </div>
    );
  }

  if (files.length === 0 && folders.length === 0) {
    return (
      <div className={styles.fileList}>
        <div className={styles.empty}>
          <svg width="80" height="80" viewBox="0 0 60 60" fill="none" xmlns="http://www.w3.org/2000/svg">
            <path d="M33.75 7.5H30H17.5C14.7386 7.5 12.5 9.73857 12.5 12.5V47.5C12.5 50.2615 14.7386 52.5 17.5 52.5H42.5C45.2615 52.5 47.5 50.2615 47.5 47.5V21.5625M33.75 7.5L47.5 21.5625M33.75 7.5V19.0625C33.75 20.4432 34.8693 21.5625 36.25 21.5625H47.5" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <p>{mode === 'trash' ? 'Trash is empty' : mode === 'favourites' ? 'No favourite files yet' : 'No files uploaded yet'}</p>
          <span>
            {mode === 'trash'
              ? 'Deleted files will appear here'
              : mode === 'favourites'
                ? 'Star files or folders to find them quickly here'
                : 'Upload your first file using the Upload button above or drag & drop here'}
          </span>
        </div>
      </div>
    );
  }

  const hasSelection = selectedIds.size > 0;
  const countParts: string[] = [];
  if (folders.length > 0) {
    countParts.push(`${folders.length} ${folders.length === 1 ? 'folder' : 'folders'}`);
  }
  if (files.length > 0) {
    countParts.push(`${files.length} ${files.length === 1 ? 'file' : 'files'}`);
  }
  const summaryLabel = countParts.join(' · ');

  const renderSortArrow = (key: SortKey) =>
    sortKey === key ? (
      <span className={styles.sortArrow} aria-hidden="true">
        {sortDir === 'asc' ? '↑' : '↓'}
      </span>
    ) : null;

  const inspectorButtonTarget = focusedItem ?? inspectorItem;
  const isInspectorOpenForTarget = Boolean(
    inspectorItem &&
      inspectorButtonTarget &&
      getItemKey(inspectorItem) === getItemKey(inspectorButtonTarget)
  );

  const renderContextMenu = () => {
    if (!contextMenu) return null;
    const item = contextMenu.item;
    const isFolder = item.mime_type === 'inode/directory';
    const isTrash = mode === 'trash';
    const canMoveOrCopy = !isTrash && hasValidId(item);
    const canCopy = canMoveOrCopy && !item.is_e2ee;
    const closeMenu = () => setContextMenu(null);

    return (
      <div
        ref={contextMenuRef}
        className={styles.contextMenu}
        style={{ left: menuPos.left, top: menuPos.top }}
        role="menu"
        aria-label={`Actions for ${item.original_name}`}
        onClick={(e) => e.stopPropagation()}
      >
        {isTrash ? (
          <>
            {!isFolder && (
              <button
                type="button"
                role="menuitem"
                className={styles.menuItem}
                onClick={() => {
                  closeMenu();
                  void handlePreview(item);
                }}
              >
                <span className={styles.menuIcon} aria-hidden="true">
                  {item.is_e2ee ? (
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                      <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                      <path d="M7 11V7a5 5 0 0 1 9.9-1" />
                    </svg>
                  ) : (
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                      <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
                      <circle cx="12" cy="12" r="3" />
                    </svg>
                  )}
                </span>
                <span className={styles.menuLabel}>
                  {item.is_e2ee ? 'Decrypt in browser' : 'Preview'}
                </span>
              </button>
            )}
            <button
              type="button"
              role="menuitem"
              className={styles.menuItem}
              onClick={() => {
                closeMenu();
                handleToggleInspectorForItem(item);
              }}
            >
              <span className={styles.menuIcon} aria-hidden="true">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <circle cx="12" cy="12" r="10" />
                  <line x1="12" y1="16" x2="12" y2="12" />
                  <line x1="12" y1="8" x2="12.01" y2="8" />
                </svg>
              </span>
              <span className={styles.menuLabel}>Inspect</span>
              <kbd className={styles.menuKbd}>i</kbd>
            </button>
            <button
              type="button"
              role="menuitem"
              className={styles.menuItem}
              onClick={() => {
                closeMenu();
                void handleRestore(item);
              }}
            >
              <span className={styles.menuIcon} aria-hidden="true">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M4 14h6v6" />
                  <path d="M20 10c0-4.418-3.582-8-8-8-3.333 0-6.188 2.045-7.355 5.03L4 14" />
                </svg>
              </span>
              <span className={styles.menuLabel}>Restore</span>
            </button>
            <div className={styles.menuDivider} role="separator" />
            <button
              type="button"
              role="menuitem"
              className={`${styles.menuItem} ${styles.menuDanger}`}
              onClick={() => {
                closeMenu();
                void handleDelete(item);
              }}
            >
              <span className={styles.menuIcon} aria-hidden="true">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <polyline points="3 6 5 6 21 6" />
                  <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" />
                  <path d="M10 11v6M14 11v6" />
                </svg>
              </span>
              <span className={styles.menuLabel}>Delete permanently</span>
            </button>
          </>
        ) : (
          <>
            <button
              type="button"
              role="menuitem"
              className={styles.menuItem}
              onClick={() => {
                closeMenu();
                if (isFolder) {
                  handleFolderClick(item);
                } else {
                  void handlePreview(item);
                }
              }}
            >
              <span className={styles.menuIcon} aria-hidden="true">
                {isFolder ? (
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
                  </svg>
                ) : item.is_e2ee ? (
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                    <path d="M7 11V7a5 5 0 0 1 9.9-1" />
                  </svg>
                ) : (
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
                    <circle cx="12" cy="12" r="3" />
                  </svg>
                )}
              </span>
              <span className={styles.menuLabel}>
                {isFolder ? 'Open' : item.is_e2ee ? 'Decrypt in browser' : 'Preview'}
              </span>
              <kbd className={styles.menuKbd}>↵</kbd>
            </button>

            <button
              type="button"
              role="menuitem"
              className={styles.menuItem}
              onClick={() => {
                closeMenu();
                if (isFolder) {
                  void handleDownloadFolder(item);
                } else {
                  void handleDownload(item);
                }
              }}
            >
              <span className={styles.menuIcon} aria-hidden="true">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                  <polyline points="7 10 12 15 17 10" />
                  <line x1="12" y1="15" x2="12" y2="3" />
                </svg>
              </span>
              <span className={styles.menuLabel}>{isFolder ? 'Download ZIP' : 'Download'}</span>
            </button>

            <button
              type="button"
              role="menuitem"
              className={styles.menuItem}
              onClick={() => {
                closeMenu();
                handleToggleInspectorForItem(item);
              }}
            >
              <span className={styles.menuIcon} aria-hidden="true">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <circle cx="12" cy="12" r="10" />
                  <line x1="12" y1="16" x2="12" y2="12" />
                  <line x1="12" y1="8" x2="12.01" y2="8" />
                </svg>
              </span>
              <span className={styles.menuLabel}>Inspect</span>
              <kbd className={styles.menuKbd}>i</kbd>
            </button>

            <div className={styles.menuDivider} role="separator" />

            {canMoveOrCopy && (
              <button
                type="button"
                role="menuitem"
                className={styles.menuItem}
                onClick={() => {
                  closeMenu();
                  setMoveCopyState({ mode: 'move', ids: [item.id], itemLabel: item.original_name });
                }}
              >
                <span className={styles.menuIcon} aria-hidden="true">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M5 12h14" />
                    <polyline points="12 5 19 12 12 19" />
                  </svg>
                </span>
                <span className={styles.menuLabel}>Move to…</span>
              </button>
            )}

            {canCopy && (
              <button
                type="button"
                role="menuitem"
                className={styles.menuItem}
                onClick={() => {
                  closeMenu();
                  setMoveCopyState({ mode: 'copy', ids: [item.id], itemLabel: item.original_name });
                }}
              >
                <span className={styles.menuIcon} aria-hidden="true">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
                    <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
                  </svg>
                </span>
                <span className={styles.menuLabel}>Copy to…</span>
              </button>
            )}

            {!isFolder && !item.is_e2ee && (
              <button
                type="button"
                role="menuitem"
                className={styles.menuItem}
                onClick={() => {
                  closeMenu();
                  setHistoryFile(item);
                }}
              >
                <span className={styles.menuIcon} aria-hidden="true">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <circle cx="12" cy="12" r="9" />
                    <polyline points="12 7 12 12 15 14" />
                  </svg>
                </span>
                <span className={styles.menuLabel}>Version history</span>
              </button>
            )}

            {(isFolder || !item.is_e2ee) && (
              <button
                type="button"
                role="menuitem"
                className={styles.menuItem}
                onClick={() => {
                  closeMenu();
                  if (isFolder) {
                    handleShareFolder(item);
                  } else {
                    handleShareFile(item);
                  }
                }}
              >
                <span className={styles.menuIcon} aria-hidden="true">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" />
                    <polyline points="15 3 21 3 21 9" />
                    <line x1="10" y1="14" x2="21" y2="3" />
                  </svg>
                </span>
                <span className={styles.menuLabel}>Share</span>
              </button>
            )}

            {isFolder && (
              <button
                type="button"
                role="menuitem"
                className={styles.menuItem}
                onClick={() => {
                  closeMenu();
                  setDropBoxFolderPath(buildFolderPath(item));
                }}
              >
                <span className={styles.menuIcon} aria-hidden="true">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <polyline points="22 12 16 12 14 15 10 15 8 12 2 12" />
                    <path d="M5.45 5.11L2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z" />
                  </svg>
                </span>
                <span className={styles.menuLabel}>Create Drop-Box</span>
              </button>
            )}

            <div className={styles.menuDivider} role="separator" />

            <button
              type="button"
              role="menuitem"
              className={styles.menuItem}
              onClick={() => {
                closeMenu();
                handleRenameStart(item);
              }}
            >
              <span className={styles.menuIcon} aria-hidden="true">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7" />
                  <path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z" />
                </svg>
              </span>
              <span className={styles.menuLabel}>Rename</span>
              <kbd className={styles.menuKbd}>F2</kbd>
            </button>

            <button
              type="button"
              role="menuitem"
              className={styles.menuItem}
              onClick={() => {
                closeMenu();
                void toggleStarredItem(item);
              }}
            >
              <span className={styles.menuIcon} aria-hidden="true">
                <svg
                  width="14"
                  height="14"
                  viewBox="0 0 24 24"
                  fill={item.is_starred ? 'currentColor' : 'none'}
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                >
                  <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
                </svg>
              </span>
              <span className={styles.menuLabel}>{item.is_starred ? 'Unstar' : 'Star'}</span>
            </button>

            <div className={styles.menuDivider} role="separator" />

            <button
              type="button"
              role="menuitem"
              className={`${styles.menuItem} ${styles.menuDanger}`}
              onClick={() => {
                closeMenu();
                void handleDelete(item);
              }}
            >
              <span className={styles.menuIcon} aria-hidden="true">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                  <polyline points="3 6 5 6 21 6" />
                  <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" />
                  <path d="M10 11v6M14 11v6" />
                </svg>
              </span>
              <span className={styles.menuLabel}>Delete</span>
              <kbd className={styles.menuKbd}>Del</kbd>
            </button>
          </>
        )}
      </div>
    );
  };

  return (
    <div
      ref={containerRef}
      className={`${styles.fileList} ${inspectorItem ? styles.inspectorOpen : ''}`}
    >
      {/* Compact 36px Explorer Toolbar Strip */}
      <div className={styles.toolbarStrip}>
        <div className={styles.toolbarLeft}>
          <span className={styles.itemCount}>{summaryLabel}</span>
          {viewMode === 'grid' && selectableIdList.length > 0 && (
            <button
              type="button"
              className={styles.toolbarQuietBtn}
              onClick={selectAllItems}
            >
              {allSelected ? 'Deselect all' : 'Select all'}
            </button>
          )}
        </div>

        <div className={styles.toolbarRight}>
          {viewMode === 'grid' && (
            <div className={styles.gridSortGroup}>
              <button
                type="button"
                className={`${styles.toolbarQuietBtn} ${sortKey === 'name' ? styles.toolbarQuietActive : ''}`}
                onClick={() => handleSortClick('name')}
              >
                Name {renderSortArrow('name')}
              </button>
              <button
                type="button"
                className={`${styles.toolbarQuietBtn} ${sortKey === 'modified' ? styles.toolbarQuietActive : ''}`}
                onClick={() => handleSortClick('modified')}
              >
                Modified {renderSortArrow('modified')}
              </button>
              <button
                type="button"
                className={`${styles.toolbarQuietBtn} ${sortKey === 'size' ? styles.toolbarQuietActive : ''}`}
                onClick={() => handleSortClick('size')}
              >
                Size {renderSortArrow('size')}
              </button>
            </div>
          )}

          {inspectorButtonTarget && (
            <button
              type="button"
              className={`${styles.inspectorToggleBtn} ${isInspectorOpenForTarget ? styles.inspectorToggleActive : ''}`}
              onClick={() => handleToggleInspectorForItem(inspectorButtonTarget)}
              title="Toggle Inspector (i)"
              aria-pressed={isInspectorOpenForTarget}
            >
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <circle cx="12" cy="12" r="10" />
                <line x1="12" y1="16" x2="12" y2="12" />
                <line x1="12" y1="8" x2="12.01" y2="8" />
              </svg>
              <span>Inspector</span>
              <kbd className={styles.inlineKbd}>i</kbd>
            </button>
          )}

          <div className={styles.viewToggle} role="group" aria-label="View mode">
            <button
              type="button"
              className={`${styles.viewToggleBtn} ${viewMode === 'list' ? styles.viewToggleActive : ''}`}
              onClick={() => handleViewModeChange('list')}
              title="List view"
              aria-label="List view"
              aria-pressed={viewMode === 'list'}
            >
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <line x1="8" y1="6" x2="21" y2="6" />
                <line x1="8" y1="12" x2="21" y2="12" />
                <line x1="8" y1="18" x2="21" y2="18" />
                <line x1="3" y1="6" x2="3.01" y2="6" />
                <line x1="3" y1="12" x2="3.01" y2="12" />
                <line x1="3" y1="18" x2="3.01" y2="18" />
              </svg>
            </button>
            <button
              type="button"
              className={`${styles.viewToggleBtn} ${viewMode === 'grid' ? styles.viewToggleActive : ''}`}
              onClick={() => handleViewModeChange('grid')}
              title="Grid view"
              aria-label="Grid view"
              aria-pressed={viewMode === 'grid'}
            >
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <rect x="3" y="3" width="7" height="7" rx="1" />
                <rect x="14" y="3" width="7" height="7" rx="1" />
                <rect x="14" y="14" width="7" height="7" rx="1" />
                <rect x="3" y="14" width="7" height="7" rx="1" />
              </svg>
            </button>
          </div>
        </div>
      </div>

      {viewMode === 'list' ? (
        <div className={`${styles.table} ${hasSelection ? styles.selectionActive : ''}`} role="table" aria-label="Files">
          <div className={styles.tableHeader} role="row">
            <div
              className={styles.colNameHeader}
              role="columnheader"
              aria-sort={sortKey === 'name' ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}
            >
              {selectableIdList.length > 0 ? (
                <label
                  className={`${styles.rowCheckbox} ${styles.headerCheckbox}`}
                  onClick={(e) => e.stopPropagation()}
                >
                  <input
                    ref={selectAllRef}
                    type="checkbox"
                    checked={allSelected}
                    onChange={selectAllItems}
                    aria-label="Select all items"
                  />
                  <span className={`${styles.checkmark} ${someSelected ? styles.indeterminate : ''}`} />
                </label>
              ) : (
                <span className={styles.checkboxSpacer} />
              )}
              <button
                type="button"
                className={`${styles.sortBtn} ${sortKey === 'name' ? styles.sortActive : ''}`}
                onClick={() => handleSortClick('name')}
                aria-pressed={sortKey === 'name'}
              >
                <span>Name</span>
                {renderSortArrow('name')}
              </button>
            </div>
            <div
              className={styles.colModified}
              role="columnheader"
              aria-sort={sortKey === 'modified' ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}
            >
              <button
                type="button"
                className={`${styles.sortBtn} ${sortKey === 'modified' ? styles.sortActive : ''}`}
                onClick={() => handleSortClick('modified')}
                aria-pressed={sortKey === 'modified'}
              >
                <span>Modified</span>
                {renderSortArrow('modified')}
              </button>
            </div>
            <div
              className={styles.colSize}
              role="columnheader"
              aria-sort={sortKey === 'size' ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}
            >
              <button
                type="button"
                className={`${styles.sortBtn} ${sortKey === 'size' ? styles.sortActive : ''}`}
                onClick={() => handleSortClick('size')}
                aria-pressed={sortKey === 'size'}
              >
                <span>Size</span>
                {renderSortArrow('size')}
              </button>
            </div>
            <div className={styles.colActions} role="columnheader" aria-label="Actions" />
          </div>

          {/* Folders */}
          {sortedFolders.map((folder) => {
            const folderKey = getItemKey(folder);
            const isRenaming = renamingKey === folderKey;
            const selectable = hasValidId(folder);
            const isSelected = selectable && selectedIds.has(folder.id);
            const isFocused = focusedKey === folderKey;
            const isMenuOpen = contextMenu ? getItemKey(contextMenu.item) === folderKey : false;
            const isDragOver = dragOverFolderKey === folderKey;

            return (
              <div
                key={folderKey}
                data-item-key={folderKey}
                className={`${styles.fileRow} ${isSelected ? styles.selectedRow : ''} ${isFocused ? styles.focusedRow : ''} ${isMenuOpen ? styles.menuOpenRow : ''} ${isDragOver ? styles.dragOverRow : ''}`}
                onDragOver={(e) => handleDragOverFolder(e, folderKey)}
                onDragLeave={(e) => handleDragLeaveFolder(e, folderKey)}
                onDrop={(e) => void handleDropOnFolder(e, folder)}
                onContextMenu={(e) => handleRowContextMenu(e, folder)}
              >
                <div
                  className={styles.fileInfo}
                  onClick={(e) => {
                    if (isRenaming) return;
                    setFocusedKey(folderKey);
                    if (e.shiftKey && selectable) {
                      toggleSelect(folder.id, true);
                      return;
                    }
                    handleFolderClick(folder);
                  }}
                  style={{ cursor: 'pointer' }}
                >
                  {selectable ? (
                    <label
                      className={`${styles.rowCheckbox} ${isSelected ? styles.rowCheckboxVisible : ''}`}
                      onMouseDown={(e) => {
                        lastMouseShiftRef.current = e.shiftKey;
                      }}
                      onClick={(e) => e.stopPropagation()}
                    >
                      <input
                        type="checkbox"
                        checked={isSelected}
                        onChange={(e) => handleCheckboxChange(folder, e)}
                        aria-label={`Select folder ${folder.original_name}`}
                      />
                      <span className={styles.checkmark} />
                    </label>
                  ) : (
                    <div className={styles.checkboxSpacer} />
                  )}

                  <div className={`${styles.fileIcon} ${styles.folderIcon}`}>
                    <svg width="22" height="22" viewBox="0 0 24 24" fill="currentColor" xmlns="http://www.w3.org/2000/svg">
                      <path d="M2.5 6.5A2.5 2.5 0 0 1 5 4h4.172a2 2 0 0 1 1.414.586l1.328 1.328A1 1 0 0 0 12.621 6.2H19a2.5 2.5 0 0 1 2.5 2.5v8.8A2.5 2.5 0 0 1 19 20H5a2.5 2.5 0 0 1-2.5-2.5v-11Z" />
                    </svg>
                  </div>
                  <div className={styles.fileName}>
                    {isRenaming ? (
                      <div className={styles.renameInput} onClick={(e) => e.stopPropagation()}>
                        <input
                          type="text"
                          value={newFileName}
                          onChange={(e) => setNewFileName(e.target.value)}
                          onKeyDown={(e) => {
                            e.stopPropagation();
                            if (e.key === 'Enter') void handleRenameSubmit(folder, true);
                            if (e.key === 'Escape') handleRenameCancel();
                          }}
                          autoFocus
                        />
                        <button type="button" onClick={() => void handleRenameSubmit(folder, true)} className={styles.saveBtn} title="Save">
                          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                            <polyline points="20 6 9 17 4 12" />
                          </svg>
                        </button>
                        <button type="button" onClick={handleRenameCancel} className={styles.cancelBtn} title="Cancel">
                          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
                            <path d="M18 6L6 18M6 6L18 18" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                          </svg>
                        </button>
                      </div>
                    ) : (
                      <>
                        <span className={styles.name}>{folder.original_name}</span>
                        <span className={styles.mobileMeta}>Folder</span>
                      </>
                    )}
                  </div>
                </div>
                <div className={styles.cellModified}>{formatShortDate(folder.updated_at || folder.created_at)}</div>
                <div className={styles.cellSize}>—</div>
                <div className={styles.fileActions}>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      handleToggleInspectorForItem(folder);
                    }}
                    title="Inspect"
                    aria-label={`Inspect ${folder.original_name}`}
                  >
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                      <circle cx="12" cy="12" r="10" />
                      <line x1="12" y1="16" x2="12" y2="12" />
                      <line x1="12" y1="8" x2="12.01" y2="8" />
                    </svg>
                  </button>
                  <button
                    type="button"
                    onClick={(e) => handleToggleStarred(folder, e)}
                    title={folder.is_starred ? 'Remove from favorites' : 'Add to favorites'}
                    className={folder.is_starred ? styles.starred : ''}
                  >
                    <svg width="16" height="16" viewBox="0 0 24 24" fill={folder.is_starred ? 'currentColor' : 'none'} stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                      <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
                    </svg>
                  </button>
                  <button
                    type="button"
                    onClick={(e) => handleMoreButtonClick(e, folder)}
                    title="More actions"
                    aria-label={`More actions for ${folder.original_name}`}
                    aria-haspopup="menu"
                    aria-expanded={isMenuOpen}
                  >
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor">
                      <circle cx="5" cy="12" r="1.75" />
                      <circle cx="12" cy="12" r="1.75" />
                      <circle cx="19" cy="12" r="1.75" />
                    </svg>
                  </button>
                </div>
              </div>
            );
          })}

          {/* Files */}
          {sortedFiles.map((file) => {
            const fileKey = getItemKey(file);
            const isRenaming = renamingKey === fileKey;
            const isSelected = selectedIds.has(file.id);
            const isFocused = focusedKey === fileKey;
            const isMenuOpen = contextMenu ? getItemKey(contextMenu.item) === fileKey : false;

            return (
              <div
                key={file.id}
                data-item-key={fileKey}
                className={`${styles.fileRow} ${isSelected ? styles.selectedRow : ''} ${isFocused ? styles.focusedRow : ''} ${isMenuOpen ? styles.menuOpenRow : ''}`}
                draggable={!isRenaming}
                onDragStart={(e) => handleDragStart(e, file)}
                onContextMenu={(e) => handleRowContextMenu(e, file)}
              >
                <div
                  className={styles.fileInfo}
                  onClick={(e) => {
                    if (isRenaming) return;
                    setFocusedKey(fileKey);
                    if (e.shiftKey) {
                      toggleSelect(file.id, true);
                      return;
                    }
                    void handlePreview(file);
                  }}
                  style={{ cursor: 'pointer' }}
                >
                  <label
                    className={`${styles.rowCheckbox} ${isSelected ? styles.rowCheckboxVisible : ''}`}
                    onMouseDown={(e) => {
                      lastMouseShiftRef.current = e.shiftKey;
                    }}
                    onClick={(e) => e.stopPropagation()}
                  >
                    <input
                      type="checkbox"
                      checked={isSelected}
                      onChange={(e) => handleCheckboxChange(file, e)}
                      aria-label={`Select ${file.original_name}`}
                    />
                    <span className={styles.checkmark} />
                  </label>

                  <FileRowThumb file={file} />

                  <div className={styles.fileName}>
                    {isRenaming ? (
                      <div className={styles.renameInput} onClick={(e) => e.stopPropagation()}>
                        <input
                          type="text"
                          value={newFileName}
                          onChange={(e) => setNewFileName(e.target.value)}
                          onKeyDown={(e) => {
                            e.stopPropagation();
                            if (e.key === 'Enter') void handleRenameSubmit(file, false);
                            if (e.key === 'Escape') handleRenameCancel();
                          }}
                          autoFocus
                        />
                        <button type="button" onClick={() => void handleRenameSubmit(file, false)} className={styles.saveBtn} title="Save">
                          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                            <polyline points="20 6 9 17 4 12" />
                          </svg>
                        </button>
                        <button type="button" onClick={handleRenameCancel} className={styles.cancelBtn} title="Cancel">
                          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
                            <path d="M18 6L6 18M6 6L18 18" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                          </svg>
                        </button>
                      </div>
                    ) : (
                      <>
                        <div className={styles.nameRow}>
                          <span className={styles.name}>{file.original_name}</span>
                          {file.is_e2ee && (
                            <span
                              className={styles.e2eeBadge}
                              title={
                                file.pq_key_fingerprint
                                  ? `Offline X25519 + ML-KEM-768 encrypted (fp: ${file.pq_key_fingerprint})`
                                  : 'Encrypted with offline X25519 + ML-KEM-768 key'
                              }
                            >
                              E2EE
                            </span>
                          )}
                        </div>
                        <span className={styles.mobileMeta}>
                          {fileService.formatFileSize(file.size)} · {formatShortDate(file.updated_at || file.created_at)}
                        </span>
                      </>
                    )}
                  </div>
                </div>
                <div className={styles.cellModified}>{formatShortDate(file.updated_at || file.created_at)}</div>
                <div className={styles.cellSize}>{fileService.formatFileSize(file.size)}</div>
                <div className={styles.fileActions}>
                  {mode === 'trash' ? (
                    <>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          void handleRestore(file);
                        }}
                        title="Restore"
                      >
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
                          <path d="M4 14h6v6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                          <path d="M20 10c0-4.418-3.582-8-8-8-3.333 0-6.188 2.045-7.355 5.03L4 14" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                        </svg>
                      </button>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          void handleDelete(file);
                        }}
                        title="Delete Permanently"
                        className={styles.danger}
                      >
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
                          <path d="M3 6H5H21" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                          <path d="M8 6V4C8 3.46957 8.21071 2.96086 8.58579 2.58579C8.96086 2.21071 9.46957 2 10 2H14C14.5304 2 15.0391 2.21071 15.4142 2.58579C15.7893 2.96086 16 3.46957 16 4V6M19 6V20C19 20.5304 18.7893 21.0391 18.4142 21.4142C18.0391 21.7893 17.5304 22 17 22H7C6.46957 22 5.96086 21.7893 5.58579 21.4142C5.21071 21.0391 5 20.5304 5 20V6H19Z" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                          <path d="M10 11L14 15" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                          <path d="M14 11L10 15" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                        </svg>
                      </button>
                      <button
                        type="button"
                        onClick={(e) => handleMoreButtonClick(e, file)}
                        title="More actions"
                        aria-label={`More actions for ${file.original_name}`}
                        aria-haspopup="menu"
                        aria-expanded={isMenuOpen}
                      >
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor">
                          <circle cx="5" cy="12" r="1.75" />
                          <circle cx="12" cy="12" r="1.75" />
                          <circle cx="19" cy="12" r="1.75" />
                        </svg>
                      </button>
                    </>
                  ) : (
                    <>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          handleToggleInspectorForItem(file);
                        }}
                        title="Inspect"
                        aria-label={`Inspect ${file.original_name}`}
                      >
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                          <circle cx="12" cy="12" r="10" />
                          <line x1="12" y1="16" x2="12" y2="12" />
                          <line x1="12" y1="8" x2="12.01" y2="8" />
                        </svg>
                      </button>
                      {!file.is_e2ee && (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setHistoryFile(file);
                          }}
                          title="Version history"
                        >
                          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                            <circle cx="12" cy="12" r="9" />
                            <polyline points="12 7 12 12 15 14" />
                          </svg>
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={(e) => handleToggleStarred(file, e)}
                        title={file.is_starred ? 'Remove from favorites' : 'Add to favorites'}
                        className={file.is_starred ? styles.starred : ''}
                      >
                        <svg width="16" height="16" viewBox="0 0 24 24" fill={file.is_starred ? 'currentColor' : 'none'} stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                          <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
                        </svg>
                      </button>
                      <button
                        type="button"
                        onClick={(e) => handleMoreButtonClick(e, file)}
                        title="More actions"
                        aria-label={`More actions for ${file.original_name}`}
                        aria-haspopup="menu"
                        aria-expanded={isMenuOpen}
                      >
                        <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor">
                          <circle cx="5" cy="12" r="1.75" />
                          <circle cx="12" cy="12" r="1.75" />
                          <circle cx="19" cy="12" r="1.75" />
                        </svg>
                      </button>
                    </>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      ) : (
        /* Grid View — 4-column Vercel × Dropbox cards */
        <div className={`${styles.gridContainer} ${hasSelection ? styles.selectionActive : ''}`}>
          {/* Folder Cards */}
          {sortedFolders.map((folder) => {
            const folderKey = getItemKey(folder);
            const isRenaming = renamingKey === folderKey;
            const selectable = hasValidId(folder);
            const isSelected = selectable && selectedIds.has(folder.id);
            const isFocused = focusedKey === folderKey;
            const isMenuOpen = contextMenu ? getItemKey(contextMenu.item) === folderKey : false;
            const isDragOver = dragOverFolderKey === folderKey;

            return (
              <div
                key={folderKey}
                data-item-key={folderKey}
                className={`${styles.gridCard} ${isSelected ? styles.gridCardSelected : ''} ${isFocused ? styles.gridCardFocused : ''} ${isMenuOpen ? styles.gridCardMenuOpen : ''} ${isDragOver ? styles.gridCardDragOver : ''}`}
                onDragOver={(e) => handleDragOverFolder(e, folderKey)}
                onDragLeave={(e) => handleDragLeaveFolder(e, folderKey)}
                onDrop={(e) => void handleDropOnFolder(e, folder)}
                onContextMenu={(e) => handleRowContextMenu(e, folder)}
                onClick={(e) => {
                  if (isRenaming) return;
                  setFocusedKey(folderKey);
                  if (e.shiftKey && selectable) {
                    toggleSelect(folder.id, true);
                    return;
                  }
                  handleFolderClick(folder);
                }}
              >
                <div className={styles.gridTop}>
                  <div className={`${styles.gridPreviewArea} ${styles.gridFolderArea}`}>
                    <svg width="44" height="44" viewBox="0 0 24 24" fill="currentColor" xmlns="http://www.w3.org/2000/svg">
                      <path d="M2.5 6.5A2.5 2.5 0 0 1 5 4h4.172a2 2 0 0 1 1.414.586l1.328 1.328A1 1 0 0 0 12.621 6.2H19a2.5 2.5 0 0 1 2.5 2.5v8.8A2.5 2.5 0 0 1 19 20H5a2.5 2.5 0 0 1-2.5-2.5v-11Z" />
                    </svg>
                  </div>

                  {selectable && (
                    <label
                      className={`${styles.rowCheckbox} ${styles.gridCheckbox} ${isSelected ? styles.rowCheckboxVisible : ''}`}
                      onMouseDown={(e) => {
                        lastMouseShiftRef.current = e.shiftKey;
                      }}
                      onClick={(e) => e.stopPropagation()}
                    >
                      <input
                        type="checkbox"
                        checked={isSelected}
                        onChange={(e) => handleCheckboxChange(folder, e)}
                        aria-label={`Select folder ${folder.original_name}`}
                      />
                      <span className={styles.checkmark} />
                    </label>
                  )}

                  <div className={styles.gridOverlayActions}>
                    <button
                      type="button"
                      className={`${styles.gridIconBtn} ${folder.is_starred ? styles.gridStarred : ''}`}
                      onClick={(e) => handleToggleStarred(folder, e)}
                      title={folder.is_starred ? 'Remove from favorites' : 'Add to favorites'}
                    >
                      <svg width="13" height="13" viewBox="0 0 24 24" fill={folder.is_starred ? 'currentColor' : 'none'} stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                        <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
                      </svg>
                    </button>
                    <button
                      type="button"
                      className={styles.gridIconBtn}
                      onClick={(e) => handleMoreButtonClick(e, folder)}
                      title="More actions"
                      aria-label={`More actions for ${folder.original_name}`}
                      aria-haspopup="menu"
                      aria-expanded={isMenuOpen}
                    >
                      <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor">
                        <circle cx="5" cy="12" r="2" />
                        <circle cx="12" cy="12" r="2" />
                        <circle cx="19" cy="12" r="2" />
                      </svg>
                    </button>
                  </div>
                </div>

                <div className={styles.gridFooter}>
                  {isRenaming ? (
                    <div className={styles.renameInput} onClick={(e) => e.stopPropagation()}>
                      <input
                        type="text"
                        value={newFileName}
                        onChange={(e) => setNewFileName(e.target.value)}
                        onKeyDown={(e) => {
                          e.stopPropagation();
                          if (e.key === 'Enter') void handleRenameSubmit(folder, true);
                          if (e.key === 'Escape') handleRenameCancel();
                        }}
                        autoFocus
                      />
                    </div>
                  ) : (
                    <>
                      <div className={styles.gridTitle} title={folder.original_name}>
                        {folder.original_name}
                      </div>
                      <div className={styles.gridMeta}>
                        <span>Folder</span>
                        <span className={styles.metaDot}>·</span>
                        <span>{formatShortDate(folder.updated_at || folder.created_at)}</span>
                      </div>
                    </>
                  )}
                </div>
              </div>
            );
          })}

          {/* File Cards */}
          {sortedFiles.map((file) => {
            const fileKey = getItemKey(file);
            const isRenaming = renamingKey === fileKey;
            const isSelected = selectedIds.has(file.id);
            const isFocused = focusedKey === fileKey;
            const isMenuOpen = contextMenu ? getItemKey(contextMenu.item) === fileKey : false;

            return (
              <div
                key={file.id}
                data-item-key={fileKey}
                className={`${styles.gridCard} ${isSelected ? styles.gridCardSelected : ''} ${isFocused ? styles.gridCardFocused : ''} ${isMenuOpen ? styles.gridCardMenuOpen : ''}`}
                draggable={!isRenaming}
                onDragStart={(e) => handleDragStart(e, file)}
                onContextMenu={(e) => handleRowContextMenu(e, file)}
                onClick={(e) => {
                  if (isRenaming) return;
                  setFocusedKey(fileKey);
                  if (e.shiftKey) {
                    toggleSelect(file.id, true);
                    return;
                  }
                  void handlePreview(file);
                }}
              >
                <div className={styles.gridTop}>
                  <GridCardMedia file={file} />

                  <label
                    className={`${styles.rowCheckbox} ${styles.gridCheckbox} ${isSelected ? styles.rowCheckboxVisible : ''}`}
                    onMouseDown={(e) => {
                      lastMouseShiftRef.current = e.shiftKey;
                    }}
                    onClick={(e) => e.stopPropagation()}
                  >
                    <input
                      type="checkbox"
                      checked={isSelected}
                      onChange={(e) => handleCheckboxChange(file, e)}
                      aria-label={`Select ${file.original_name}`}
                    />
                    <span className={styles.checkmark} />
                  </label>

                  <div className={styles.gridOverlayActions}>
                    {mode !== 'trash' && !file.is_e2ee && (
                      <button
                        type="button"
                        className={styles.gridIconBtn}
                        onClick={(e) => {
                          e.stopPropagation();
                          setHistoryFile(file);
                        }}
                        title="Version history"
                      >
                        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                          <circle cx="12" cy="12" r="9" />
                          <polyline points="12 7 12 12 15 14" />
                        </svg>
                      </button>
                    )}
                    {mode !== 'trash' && (
                      <button
                        type="button"
                        className={`${styles.gridIconBtn} ${file.is_starred ? styles.gridStarred : ''}`}
                        onClick={(e) => handleToggleStarred(file, e)}
                        title={file.is_starred ? 'Remove from favorites' : 'Add to favorites'}
                      >
                        <svg width="13" height="13" viewBox="0 0 24 24" fill={file.is_starred ? 'currentColor' : 'none'} stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                          <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
                        </svg>
                      </button>
                    )}
                    <button
                      type="button"
                      className={styles.gridIconBtn}
                      onClick={(e) => handleMoreButtonClick(e, file)}
                      title="More actions"
                      aria-label={`More actions for ${file.original_name}`}
                      aria-haspopup="menu"
                      aria-expanded={isMenuOpen}
                    >
                      <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor">
                        <circle cx="5" cy="12" r="2" />
                        <circle cx="12" cy="12" r="2" />
                        <circle cx="19" cy="12" r="2" />
                      </svg>
                    </button>
                  </div>
                </div>

                <div className={styles.gridFooter}>
                  {isRenaming ? (
                    <div className={styles.renameInput} onClick={(e) => e.stopPropagation()}>
                      <input
                        type="text"
                        value={newFileName}
                        onChange={(e) => setNewFileName(e.target.value)}
                        onKeyDown={(e) => {
                          e.stopPropagation();
                          if (e.key === 'Enter') void handleRenameSubmit(file, false);
                          if (e.key === 'Escape') handleRenameCancel();
                        }}
                        autoFocus
                      />
                    </div>
                  ) : (
                    <>
                      <div className={styles.gridTitle} title={file.original_name}>
                        {file.original_name}
                      </div>
                      <div className={styles.gridMeta}>
                        <span className={styles.gridSize}>{fileService.formatFileSize(file.size)}</span>
                        <span className={styles.metaDot}>·</span>
                        <span>{formatShortDate(file.updated_at || file.created_at)}</span>
                      </div>
                    </>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Right-click & More Context Menu */}
      {renderContextMenu()}

      {/* Floating Batch Action Bar */}
      {hasSelection && (
        <div className={styles.batchBar}>
          <div className={styles.batchInfo}>
            <span className={styles.batchCount}>{selectedIds.size} selected</span>
            {selectableIdList.length > 1 && (
              <button
                type="button"
                className={styles.batchTextBtn}
                onClick={selectAllItems}
                disabled={batchLoading}
              >
                {allSelected ? 'Deselect all' : `Select all (${selectableIdList.length})`}
              </button>
            )}
          </div>

          <div className={styles.batchActions}>
            {mode === 'trash' ? (
              <>
                <button
                  type="button"
                  className={styles.batchPrimaryBtn}
                  onClick={() => void handleBatchAction('restore')}
                  disabled={batchLoading}
                >
                  Restore
                </button>
                <button
                  type="button"
                  className={styles.batchDangerBtn}
                  onClick={() => void handleBatchAction('permanent_delete')}
                  disabled={batchLoading}
                >
                  Delete Permanently
                </button>
              </>
            ) : (
              <>
                <button
                  type="button"
                  className={styles.batchPrimaryBtn}
                  onClick={() => void handleBatchDownload()}
                  disabled={batchLoading}
                >
                  Download ZIP
                </button>
                <button
                  type="button"
                  className={styles.batchSecondaryBtn}
                  onClick={() =>
                    setMoveCopyState({ mode: 'move', ids: Array.from(selectedIds) })
                  }
                  disabled={batchLoading}
                >
                  Move
                </button>
                <button
                  type="button"
                  className={styles.batchSecondaryBtn}
                  onClick={() =>
                    setMoveCopyState({ mode: 'copy', ids: Array.from(selectedIds) })
                  }
                  disabled={batchLoading}
                >
                  Copy
                </button>
                <button
                  type="button"
                  className={styles.batchDangerBtn}
                  onClick={() => void handleBatchAction('delete')}
                  disabled={batchLoading}
                >
                  Delete
                </button>
              </>
            )}
            <button
              type="button"
              className={styles.batchCloseBtn}
              onClick={clearSelection}
              disabled={batchLoading}
              title="Clear selection"
              aria-label="Clear selection"
            >
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M18 6L6 18M6 6L18 18" />
              </svg>
            </button>
          </div>
        </div>
      )}

      {/* Slide-over File Inspector */}
      <FileInspector
        file={inspectorItem}
        onClose={() => setInspectorKey(null)}
        onDownload={(item) =>
          item.mime_type === 'inode/directory'
            ? void handleDownloadFolder(item)
            : void handleDownload(item)
        }
        onShare={
          mode !== 'trash' && inspectorItem && !inspectorItem.is_e2ee
            ? (item) =>
                item.mime_type === 'inode/directory'
                  ? handleShareFolder(item)
                  : handleShareFile(item)
            : undefined
        }
        onOpenVersions={mode !== 'trash' ? (item) => setHistoryFile(item) : undefined}
        onToggleStar={mode !== 'trash' ? (item) => void toggleStarredItem(item) : undefined}
        onDelete={(item) => void handleDelete(item)}
        onDecryptInBrowser={(item) => setDecryptFile(item)}
      />

      {decryptFile && (
        <PQDecryptModal
          file={decryptFile}
          onClose={() => setDecryptFile(null)}
        />
      )}

      {previewFile && (
        <FilePreview
          file={previewFile}
          files={sortedFiles}
          onNavigate={(nextFile) => {
            setPreviewFile(nextFile);
            setFocusedKey(`file:${nextFile.id}`);
          }}
          onFileUpdated={() => {
            void loadFiles();
          }}
          onClose={() => setPreviewFile(null)}
        />
      )}

      <MoveCopyModal
        isOpen={!!moveCopyState}
        mode={moveCopyState?.mode ?? 'move'}
        itemCount={moveCopyState?.ids.length ?? 0}
        itemLabel={moveCopyState?.itemLabel}
        currentPath={currentPath}
        onClose={() => setMoveCopyState(null)}
        onConfirm={handleMoveCopyConfirm}
      />

      <ShareModal
        isOpen={!!shareTarget}
        onClose={() => setShareTarget(null)}
        file={shareTarget?.file ?? null}
        folderPath={shareTarget?.folderPath ?? null}
        folderName={shareTarget?.folderName ?? null}
      />

      <DropBoxModal
        isOpen={!!dropBoxFolderPath}
        onClose={() => setDropBoxFolderPath(null)}
        defaultFolderPath={dropBoxFolderPath || '/'}
      />

      <VersionHistoryModal
        isOpen={!!historyFile}
        onClose={() => setHistoryFile(null)}
        file={historyFile}
        onRestored={() => {
          void loadFiles();
        }}
      />
    </div>
  );
}
