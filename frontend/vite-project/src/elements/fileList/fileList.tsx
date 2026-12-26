import {
  useCallback,
  useEffect,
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
import { getMaxPreviewBytes, isStreamableFile } from '../../utils/previewSafety';
import { useToast } from '../../contexts/useToast';
import { useConfirm } from '../../contexts/confirmContext';
import { emitStorageChanged } from '../../utils/storageEvents';
import DataPulseLoader from '../Logo/DataPulseLoader';

function extractFileErrorMessage(err: unknown, fallback: string): string {
  const apiErr = (err as { response?: { data?: { error?: string } } })?.response?.data?.error;
  return apiErr && apiErr.trim() ? apiErr : fallback;
}
import {
  buildFolderPath as buildFolderPathForCurrent,
  computeNextSelection,
  computeNextSort,
  formatMoveCopyTargetLabel,
  formatSummaryLabel,
  getDownloadFilename,
  getItemKey as getItemKeyForCurrent,
  hasValidId,
  isFolderItem,
  partitionEntries,
  readStoredViewMode,
  sortFiles,
  sortFolders,
  writeStoredViewMode,
  type ContextMenuState,
  type FileListMode,
  type MoveCopyState,
  type ShareTarget,
  type SortDir,
  type SortKey,
  type ViewMode,
} from './fileListHelpers';
import FileListContextMenu from './FileListContextMenu';
import FileListModals, { FileListBatchBar } from './FileListModals';
import { FileListGridView, FileListTableView, FileListToolbar } from './FileListViews';
import { useFileListKeyboard } from './useFileListKeyboard';

interface FileListProps {
  refreshTrigger?: number;
  currentPath?: string;
  mode?: FileListMode;
  previewFileId?: string | null;
  onPreviewConsumed?: () => void;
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

  const containerRef = useRef<HTMLDivElement>(null);
  const selectAllRef = useRef<HTMLInputElement>(null);
  const lastSelectedIdRef = useRef<string | null>(null);
  const lastMouseShiftRef = useRef(false);
  const lastConsumedPreviewRef = useRef<string | null>(null);
  const loadEpochRef = useRef(0);
  const loadAbortRef = useRef<AbortController | null>(null);

  const navigate = useNavigate();
  const { addToast } = useToast();
  const confirm = useConfirm();

  const buildFolderPath = useCallback(
    (folder: FileMetadata) => buildFolderPathForCurrent(folder, currentPath),
    [currentPath]
  );

  const getItemKey = useCallback(
    (item: FileMetadata) => getItemKeyForCurrent(item, currentPath),
    [currentPath]
  );

  const handleViewModeChange = (next: ViewMode) => {
    setViewMode(next);
    writeStoredViewMode(next);
  };

  const handleSortClick = (key: SortKey) => {
    const next = computeNextSort(sortKey, sortDir, key);
    setSortKey(next.sortKey);
    setSortDir(next.sortDir);
  };

  const loadFiles = useCallback(async () => {
    loadAbortRef.current?.abort();
    const controller = new AbortController();
    loadAbortRef.current = controller;
    const epoch = ++loadEpochRef.current;

    try {
      setLoading(true);
      setError(null);

      let pathFiles: FileMetadata[] = [];

      if (mode === 'favourites') {
        pathFiles = await fileService.getStarredFiles(controller.signal);
      } else if (mode === 'trash') {
        pathFiles = await fileService.getDeletedFiles(controller.signal);
      } else {
        const sanitizedPath = normalizePath(currentPath);
        pathFiles = await fileService.getFilesByPath(sanitizedPath, controller.signal);
      }

      if (loadEpochRef.current !== epoch || controller.signal.aborted) {
        return;
      }

      const { folders: uniqueFolders, files: filesOnly } = partitionEntries(pathFiles, currentPath);

      setFolders(uniqueFolders);
      setFiles(filesOnly);
      setSelectedIds(new Set());
      lastSelectedIdRef.current = null;
      setPreviewFile((prev) => {
        if (!prev) return null;
        const refreshed = filesOnly.find((f) => f.id === prev.id);
        return refreshed ?? prev;
      });
    } catch (err) {
      if (
        loadEpochRef.current !== epoch ||
        controller.signal.aborted ||
        fileService.isAbortError(err)
      ) {
        return;
      }
      console.error('Failed to load files:', err);
      setError('Failed to load files');
    } finally {
      if (loadEpochRef.current === epoch && !controller.signal.aborted) {
        setLoading(false);
      }
    }
  }, [mode, currentPath]);

  useEffect(() => {
    void loadFiles();
  }, [refreshTrigger, loadFiles]);

  useEffect(() => {
    return () => {
      loadEpochRef.current += 1;
      loadAbortRef.current?.abort();
      loadAbortRef.current = null;
    };
  }, []);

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
  const sortedFolders = useMemo(
    () => sortFolders(folders, sortKey, sortDir),
    [folders, sortKey, sortDir]
  );

  const sortedFiles = useMemo(() => sortFiles(files, sortKey, sortDir), [files, sortKey, sortDir]);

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

  const toggleSelect = useCallback(
    (itemId: string, shiftKey = false) => {
      setSelectedIds((prev) =>
        computeNextSelection(prev, itemId, selectableIdList, lastSelectedIdRef.current, shiftKey)
      );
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
        emitStorageChanged();
        await loadFiles();

        if (action === 'delete') {
          addToast(`Moved ${ids.length} item${ids.length > 1 ? 's' : ''} to trash`, 'info', {
            duration: 7000,
            action: {
              label: 'Undo',
              onClick: async () => {
                try {
                  await fileService.batchAction('restore', ids);
                  emitStorageChanged();
                  addToast(`Restored ${ids.length} item${ids.length > 1 ? 's' : ''}`, 'success');
                  await loadFiles();
                } catch (restoreErr) {
                  console.error('Failed to undo batch delete:', restoreErr);
                  addToast(extractFileErrorMessage(restoreErr, 'Failed to restore items'), 'error');
                }
              },
            },
          });
        } else if (action === 'restore') {
          addToast(`Restored ${ids.length} item${ids.length > 1 ? 's' : ''}`, 'success');
        } else {
          addToast(`Permanently deleted ${ids.length} item${ids.length > 1 ? 's' : ''}`, 'success');
        }
      } catch (err) {
        console.error(`Batch ${action} failed:`, err);
        addToast(extractFileErrorMessage(err, 'Batch action failed'), 'error');
      } finally {
        setBatchLoading(false);
      }
    },
    [selectedIds, confirm, loadFiles, addToast]
  );

  const handleDownload = useCallback(
    async (file: FileMetadata) => {
      try {
        await fileService.downloadFile(file.id, getDownloadFilename(file));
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
      const isFolder = isFolderItem(item);

      if (isTrash) {
        const ok = await confirm({
          title: `Permanently delete "${item.original_name}"?`,
          message: isFolder
            ? 'This folder and all files inside it will be permanently removed. This cannot be undone.'
            : 'This file and all of its snapshots will be permanently removed. This cannot be undone.',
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
          emitStorageChanged();
          addToast(`Permanently deleted "${item.original_name}"`, 'success');
          await loadFiles();
        } else if (isFolder) {
          await fileService.deleteFolder(buildFolderPath(item));
          emitStorageChanged();
          addToast(`Deleted folder "${item.original_name}"`, 'success');
          await loadFiles();
        } else {
          // Soft-delete executes immediately with an Undo toast action
          await fileService.deleteFile(item.id);
          emitStorageChanged();
          await loadFiles();
          addToast(`Moved "${item.original_name}" to trash`, 'info', {
            duration: 7000,
            action: {
              label: 'Undo',
              onClick: async () => {
                try {
                  await fileService.restoreFile(item.id);
                  emitStorageChanged();
                  addToast(`Restored "${item.original_name}"`, 'success');
                  await loadFiles();
                } catch (restoreErr) {
                  console.error('Failed to undo delete:', restoreErr);
                  addToast(
                    extractFileErrorMessage(restoreErr, `Failed to restore "${item.original_name}"`),
                    'error'
                  );
                }
              },
            },
          });
        }
      } catch (err) {
        console.error('Failed to delete item:', err);
        addToast(extractFileErrorMessage(err, 'Failed to delete item'), 'error');
      }
    },
    [mode, confirm, buildFolderPath, addToast, loadFiles]
  );

  const handleRestore = useCallback(
    async (file: FileMetadata) => {
      try {
        await fileService.restoreFile(file.id);
        emitStorageChanged();
        addToast(`Restored "${file.original_name}"`, 'success');
        await loadFiles();
      } catch (err) {
        console.error('Failed to restore file:', err);
        addToast(extractFileErrorMessage(err, `Failed to restore "${file.original_name}"`), 'error');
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
        if (isFolderItem(item)) {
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
      if (mode === 'trash') return;
      const newPath = buildFolderPath(folder);
      navigate(`/storage?path=${encodeURIComponent(newPath)}`);
    },
    [mode, buildFolderPath, navigate]
  );

  const handlePreview = useCallback(
    async (file: FileMetadata) => {
      if (file.is_e2ee) {
        setDecryptFile(file);
        return;
      }
      // Video, audio, and images stream natively with HTTP Range 206 - no size cap.
      // PDFs (50 MB) and client-parsed documents (25 MB) are fetched into browser memory.
      const maxPreviewBytes = getMaxPreviewBytes(file.original_name, file.mime_type);
      if (
        !isStreamableFile(file.original_name, file.mime_type) &&
        file.size > maxPreviewBytes
      ) {
        const shouldDownload = await confirm({
          title: 'File too large to preview',
          message: `"${file.original_name}" (${fileService.formatFileSize(file.size)}) exceeds the ${fileService.formatFileSize(maxPreviewBytes)} browser preview limit. Download instead?`,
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
    (item: FileMetadata, x: number, y: number, triggerEl?: HTMLElement | null) => {
      const key = getItemKey(item);
      setFocusedKey(key);
      setContextMenu({ item, x, y, triggerEl });
    },
    [getItemKey]
  );

  const closeContextMenu = useCallback(() => {
    setContextMenu(null);
  }, []);

  const handleRowContextMenu = (e: ReactMouseEvent, item: FileMetadata) => {
    if (renamingKey === getItemKey(item)) return;
    e.preventDefault();
    e.stopPropagation();
    openContextMenuAt(item, e.clientX, e.clientY, e.currentTarget as HTMLElement);
  };

  const handleMoreButtonClick = (e: ReactMouseEvent<HTMLButtonElement>, item: FileMetadata) => {
    e.stopPropagation();
    const rect = e.currentTarget.getBoundingClientRect();
    openContextMenuAt(item, rect.right - 210, rect.bottom + 6, e.currentTarget);
  };

  const handleMoveCopyConfirm = async (targetPath: string) => {
    if (!moveCopyState) return;
    const { mode: opMode, ids, itemLabel } = moveCopyState;
    const label = formatMoveCopyTargetLabel(ids, itemLabel);

    if (opMode === 'move') {
      await fileService.batchAction('move', ids, targetPath);
      emitStorageChanged();
      addToast(`Moved ${label} to ${targetPath}`, 'success');
    } else {
      await fileService.copyFiles(ids, targetPath);
      emitStorageChanged();
      addToast(`Copied ${label} to ${targetPath}`, 'success');
    }

    setMoveCopyState(null);
    clearSelection();
    await loadFiles();
  };

  const handleDragStart = (e: DragEvent, file: FileMetadata) => {
    if (isFolderItem(file)) {
      e.preventDefault();
      return;
    }
    e.dataTransfer.setData('application/json', JSON.stringify(file));
    e.dataTransfer.effectAllowed = 'move';
  };

  const handleDragOverFolder = (e: DragEvent, folderKey: string) => {
    if (mode === 'trash') return;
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
    if (mode === 'trash') return;
    e.preventDefault();
    setDragOverFolderKey(null);
    const data = e.dataTransfer.getData('application/json');
    if (!data) return;

    try {
      const draggedFile: FileMetadata = JSON.parse(data);
      if (draggedFile.id === targetFolder.id) return;
      if (isFolderItem(draggedFile)) return;

      const targetPath = buildFolderPath(targetFolder);
      await fileService.moveFile(draggedFile.id, targetPath);
      emitStorageChanged();
      addToast(`Moved "${draggedFile.original_name}" to "${targetFolder.original_name}"`, 'success');
      await loadFiles();
    } catch (err) {
      console.error('Failed to move file:', err);
      addToast('Failed to move file', 'error');
    }
  };

  useFileListKeyboard({
    enabled: !loading,
    suppressed: Boolean(
      previewFile ||
        decryptFile ||
        shareTarget ||
        dropBoxFolderPath ||
        historyFile ||
        moveCopyState ||
        renamingKey ||
        contextMenu
    ),
    mode,
    allItems,
    selectableIdList,
    focusedKey,
    focusedItem,
    inspectorKey,
    selectedCount: selectedIds.size,
    containerRef,
    getItemKey,
    onSelectAll: setSelectedIds,
    onClearSelection: clearSelection,
    onSetFocusedKey: setFocusedKey,
    onSetInspectorKey: setInspectorKey,
    onOpenFolder: handleFolderClick,
    onPreview: (file) => void handlePreview(file),
    onRenameStart: handleRenameStart,
    onToggleInspector: handleToggleInspectorForItem,
    onDelete: (item) => void handleDelete(item),
    onBatchDelete: (action) => void handleBatchAction(action),
  });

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
          <svg width="80" height="80" viewBox="0 0 60 60" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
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
  const summaryLabel = formatSummaryLabel(folders.length, files.length);

  const inspectorButtonTarget = focusedItem ?? inspectorItem;
  const isInspectorOpenForTarget = Boolean(
    inspectorItem &&
      inspectorButtonTarget &&
      getItemKey(inspectorItem) === getItemKey(inspectorButtonTarget)
  );

  const sharedViewProps = {
    mode,
    sortedFolders,
    sortedFiles,
    hasSelection,
    selectedIds,
    focusedKey,
    contextMenu,
    dragOverFolderKey,
    renamingKey,
    newFileName,
    getItemKey,
    onNewFileNameChange: setNewFileName,
    onRenameSubmit: (item: FileMetadata, isFolder: boolean) =>
      void handleRenameSubmit(item, isFolder),
    onRenameCancel: handleRenameCancel,
    onFocusItem: setFocusedKey,
    onToggleSelect: toggleSelect,
    onCheckboxMouseDown: (shiftKey: boolean) => {
      lastMouseShiftRef.current = shiftKey;
    },
    onCheckboxChange: handleCheckboxChange,
    onFolderClick: handleFolderClick,
    onPreview: (file: FileMetadata) => void handlePreview(file),
    onToggleInspector: handleToggleInspectorForItem,
    onToggleStarred: handleToggleStarred,
    onOpenVersionHistory: (file: FileMetadata) => setHistoryFile(file),
    onRestore: (file: FileMetadata) => void handleRestore(file),
    onDelete: (file: FileMetadata) => void handleDelete(file),
    onRowContextMenu: handleRowContextMenu,
    onMoreButtonClick: handleMoreButtonClick,
    onDragStart: handleDragStart,
    onDragOverFolder: handleDragOverFolder,
    onDragLeaveFolder: handleDragLeaveFolder,
    onDropOnFolder: (e: DragEvent, targetFolder: FileMetadata) =>
      void handleDropOnFolder(e, targetFolder),
  };

  const selectedItems = allItems.filter((item) => hasValidId(item) && selectedIds.has(item.id));
  const copyableSelectedIds = selectedItems
    .filter((item) => !item.is_e2ee)
    .map((item) => item.id);
  const canBatchCopy = copyableSelectedIds.length > 0;

  return (
    <div
      ref={containerRef}
      className={`${styles.fileList} ${inspectorItem ? styles.inspectorOpen : ''}`}
    >
      {/* Compact 36px Explorer Toolbar Strip */}
      <FileListToolbar
        summaryLabel={summaryLabel}
        viewMode={viewMode}
        sortKey={sortKey}
        sortDir={sortDir}
        selectableCount={selectableIdList.length}
        allSelected={allSelected}
        inspectorButtonTarget={inspectorButtonTarget}
        isInspectorOpenForTarget={isInspectorOpenForTarget}
        onSelectAll={selectAllItems}
        onSortClick={handleSortClick}
        onToggleInspector={handleToggleInspectorForItem}
        onViewModeChange={handleViewModeChange}
      />

      {viewMode === 'list' ? (
        <FileListTableView
          {...sharedViewProps}
          sortKey={sortKey}
          sortDir={sortDir}
          selectableCount={selectableIdList.length}
          allSelected={allSelected}
          someSelected={someSelected}
          selectAllRef={selectAllRef}
          onSelectAll={selectAllItems}
          onSortClick={handleSortClick}
        />
      ) : (
        <FileListGridView {...sharedViewProps} />
      )}

      {/* Right-click & More Context Menu */}
      <FileListContextMenu
        contextMenu={contextMenu}
        mode={mode}
        currentPath={currentPath}
        onClose={closeContextMenu}
        onOpenFolder={handleFolderClick}
        onPreview={(file) => void handlePreview(file)}
        onDownloadFile={(file) => void handleDownload(file)}
        onDownloadFolder={(folder) => void handleDownloadFolder(folder)}
        onInspect={handleToggleInspectorForItem}
        onMove={(item) =>
          setMoveCopyState({ mode: 'move', ids: [item.id], itemLabel: item.original_name })
        }
        onCopy={(item) =>
          setMoveCopyState({ mode: 'copy', ids: [item.id], itemLabel: item.original_name })
        }
        onVersionHistory={(file) => setHistoryFile(file)}
        onShareFile={handleShareFile}
        onShareFolder={handleShareFolder}
        onCreateDropBox={(folderPath) => setDropBoxFolderPath(folderPath)}
        onRename={handleRenameStart}
        onToggleStar={(item) => void toggleStarredItem(item)}
        onRestore={(file) => void handleRestore(file)}
        onDelete={(item) => void handleDelete(item)}
      />

      {/* Floating Batch Action Bar */}
      <FileListBatchBar
        mode={mode}
        selectedCount={selectedIds.size}
        totalSelectableCount={selectableIdList.length}
        allSelected={allSelected}
        canCopy={canBatchCopy}
        batchLoading={batchLoading}
        onToggleSelectAll={selectAllItems}
        onBatchDownload={() => void handleBatchDownload()}
        onBatchMove={() => setMoveCopyState({ mode: 'move', ids: Array.from(selectedIds) })}
        onBatchCopy={() => {
          if (copyableSelectedIds.length > 0) {
            setMoveCopyState({ mode: 'copy', ids: copyableSelectedIds });
          }
        }}
        onBatchDelete={() => void handleBatchAction('delete')}
        onBatchRestore={() => void handleBatchAction('restore')}
        onBatchPermanentDelete={() => void handleBatchAction('permanent_delete')}
        onClearSelection={clearSelection}
      />

      {/* Slide-over Inspector + Modals */}
      <FileListModals
        mode={mode}
        currentPath={currentPath}
        sortedFiles={sortedFiles}
        inspectorItem={inspectorItem}
        decryptFile={decryptFile}
        previewFile={previewFile}
        moveCopyState={moveCopyState}
        shareTarget={shareTarget}
        dropBoxFolderPath={dropBoxFolderPath}
        historyFile={historyFile}
        onCloseInspector={() => setInspectorKey(null)}
        onDownloadFile={(file) => void handleDownload(file)}
        onDownloadFolder={(folder) => void handleDownloadFolder(folder)}
        onShareFile={handleShareFile}
        onShareFolder={handleShareFolder}
        onOpenVersions={(file) => setHistoryFile(file)}
        onToggleStar={(item) => void toggleStarredItem(item)}
        onDelete={(item) => void handleDelete(item)}
        onOpenDecrypt={(file) => setDecryptFile(file)}
        onCloseDecrypt={() => setDecryptFile(null)}
        onNavigatePreview={(nextFile) => {
          setPreviewFile(nextFile);
          setFocusedKey(`file:${nextFile.id}`);
        }}
        onFilesUpdated={() => {
          void loadFiles();
        }}
        onClosePreview={() => setPreviewFile(null)}
        onCloseMoveCopy={() => setMoveCopyState(null)}
        onConfirmMoveCopy={handleMoveCopyConfirm}
        onCloseShare={() => setShareTarget(null)}
        onCloseDropBox={() => setDropBoxFolderPath(null)}
        onCloseHistory={() => setHistoryFile(null)}
      />
    </div>
  );
}
