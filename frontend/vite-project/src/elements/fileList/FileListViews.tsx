import {
  useEffect,
  useState,
  type ChangeEvent,
  type DragEvent,
  type MouseEvent as ReactMouseEvent,
  type RefObject,
} from 'react';
import type { FileMetadata } from '../../types/file';
import { fileService } from '../../services/fileService';
import styles from './fileList.module.scss';
import {
  classifyFileVisualKind,
  formatShortDate,
  getGridExtensionBadge,
  hasValidId,
  shouldUseStreamImageThumbnail,
  type ContextMenuState,
  type FileListMode,
  type SortDir,
  type SortKey,
  type ViewMode,
} from './fileListHelpers';
import { InlineRenameInput } from './FileListModals';

export interface FileListToolbarProps {
  summaryLabel: string;
  viewMode: ViewMode;
  sortKey: SortKey;
  sortDir: SortDir;
  selectableCount: number;
  allSelected: boolean;
  inspectorButtonTarget: FileMetadata | null;
  isInspectorOpenForTarget: boolean;
  onSelectAll: () => void;
  onSortClick: (key: SortKey) => void;
  onToggleInspector: (item: FileMetadata) => void;
  onViewModeChange: (mode: ViewMode) => void;
}

export function FileListToolbar({
  summaryLabel,
  viewMode,
  sortKey,
  sortDir,
  selectableCount,
  allSelected,
  inspectorButtonTarget,
  isInspectorOpenForTarget,
  onSelectAll,
  onSortClick,
  onToggleInspector,
  onViewModeChange,
}: FileListToolbarProps) {
  const renderSortArrow = (key: SortKey) =>
    sortKey === key ? (
      <span className={styles.sortArrow} aria-hidden="true">
        {sortDir === 'asc' ? '↑' : '↓'}
      </span>
    ) : null;

  return (
    <div className={styles.toolbarStrip}>
      <div className={styles.toolbarLeft}>
        <span className={styles.itemCount}>{summaryLabel}</span>
        {viewMode === 'grid' && selectableCount > 0 && (
          <button
            type="button"
            className={styles.toolbarQuietBtn}
            onClick={onSelectAll}
          >
            {allSelected ? 'Deselect all' : 'Select all'}
          </button>
        )}
      </div>

      <div className={styles.toolbarRight}>
        {viewMode === 'grid' && (
          <div className={styles.gridSortGroup} role="group" aria-label="Sort files">
            <button
              type="button"
              aria-pressed={sortKey === 'name'}
              className={`${styles.toolbarQuietBtn} ${sortKey === 'name' ? styles.toolbarQuietActive : ''}`}
              onClick={() => onSortClick('name')}
            >
              Name {renderSortArrow('name')}
            </button>
            <button
              type="button"
              aria-pressed={sortKey === 'modified'}
              className={`${styles.toolbarQuietBtn} ${sortKey === 'modified' ? styles.toolbarQuietActive : ''}`}
              onClick={() => onSortClick('modified')}
            >
              Modified {renderSortArrow('modified')}
            </button>
            <button
              type="button"
              aria-pressed={sortKey === 'size'}
              className={`${styles.toolbarQuietBtn} ${sortKey === 'size' ? styles.toolbarQuietActive : ''}`}
              onClick={() => onSortClick('size')}
            >
              Size {renderSortArrow('size')}
            </button>
          </div>
        )}

        {inspectorButtonTarget && (
          <button
            type="button"
            className={`${styles.inspectorToggleBtn} ${isInspectorOpenForTarget ? styles.inspectorToggleActive : ''}`}
            onClick={() => onToggleInspector(inspectorButtonTarget)}
            title="Toggle Inspector (i)"
            aria-pressed={isInspectorOpenForTarget}
          >
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <circle cx="12" cy="12" r="10" />
              <line x1="12" y1="16" x2="12" y2="12" />
              <line x1="12" y1="8" x2="12.01" y2="8" />
            </svg>
            <span>Inspector</span>
            <kbd className={styles.inlineKbd} aria-hidden="true">i</kbd>
          </button>
        )}

        <div className={styles.viewToggle} role="group" aria-label="View mode">
          <button
            type="button"
            className={`${styles.viewToggleBtn} ${viewMode === 'list' ? styles.viewToggleActive : ''}`}
            onClick={() => onViewModeChange('list')}
            title="List view"
            aria-label="List view"
            aria-pressed={viewMode === 'list'}
          >
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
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
            onClick={() => onViewModeChange('grid')}
            title="Grid view"
            aria-label="Grid view"
            aria-pressed={viewMode === 'grid'}
          >
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <rect x="3" y="3" width="7" height="7" rx="1" />
              <rect x="14" y="3" width="7" height="7" rx="1" />
              <rect x="14" y="14" width="7" height="7" rx="1" />
              <rect x="3" y="14" width="7" height="7" rx="1" />
            </svg>
          </button>
        </div>
      </div>
    </div>
  );
}

export function FileRowThumb({ file }: { file: FileMetadata }) {
  const [failed, setFailed] = useState(false);
  const kind = classifyFileVisualKind(file);

  if (kind === 'e2ee') {
    return (
      <div className={`${styles.fileIcon} ${styles.e2eeIcon}`}>
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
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

  if (kind === 'audio') {
    return (
      <div className={`${styles.fileIcon} ${styles.audioIcon}`}>
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M9 18V5l12-2v13" />
          <circle cx="6" cy="18" r="3" />
          <circle cx="18" cy="16" r="3" />
        </svg>
      </div>
    );
  }

  if (kind === 'video') {
    return (
      <div className={`${styles.fileIcon} ${styles.videoIcon}`}>
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <polygon points="5 3 19 12 5 21 5 3" />
        </svg>
      </div>
    );
  }

  return (
    <div className={styles.fileIcon}>
      <svg width="24" height="24" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
        <path d="M13 2H6C5.46957 2 4.96086 2.21071 4.58579 2.58579C4.21071 2.96086 4 3.46957 4 4V20C4 20.5304 4.21071 21.0391 4.58579 21.4142C4.96086 21.7893 5.46957 22 6 22H18C18.5304 22 19.0391 21.7893 19.4142 21.4142C19.7893 21.0391 20 20.5304 20 20V9M13 2L20 9M13 2V9H20" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    </div>
  );
}

export function GridCardMedia({ file }: { file: FileMetadata }) {
  const [thumbFailed, setThumbFailed] = useState(false);

  useEffect(() => {
    setThumbFailed(false);
  }, [file.id, file.has_thumbnail]);

  const kind = classifyFileVisualKind(file);

  if (kind === 'e2ee') {
    return (
      <div className={styles.gridPreviewArea}>
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
          <path d="M7 11V7a5 5 0 0 1 10 0v4" />
        </svg>
        <span className={styles.gridExtBadge}>E2EE</span>
      </div>
    );
  }

  const thumbSrc = file.has_thumbnail
    ? fileService.getThumbnailUrl(file.id)
    : shouldUseStreamImageThumbnail(file)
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

  const badge = getGridExtensionBadge(file.original_name);

  if (kind === 'audio') {
    return (
      <div className={styles.gridPreviewArea}>
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M9 18V5l12-2v13" />
          <circle cx="6" cy="18" r="3" />
          <circle cx="18" cy="16" r="3" />
        </svg>
        <span className={styles.gridExtBadge}>{badge}</span>
      </div>
    );
  }

  if (kind === 'video') {
    return (
      <div className={styles.gridPreviewArea}>
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <polygon points="5 3 19 12 5 21 5 3" />
        </svg>
        <span className={styles.gridExtBadge}>{badge}</span>
      </div>
    );
  }

  return (
    <div className={styles.gridPreviewArea}>
      <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
        <polyline points="14 2 14 8 20 8" />
        <line x1="8" y1="13" x2="16" y2="13" />
        <line x1="8" y1="17" x2="13" y2="17" />
      </svg>
      <span className={styles.gridExtBadge}>{badge}</span>
    </div>
  );
}

export interface FileListViewSharedProps {
  mode: FileListMode;
  sortedFolders: FileMetadata[];
  sortedFiles: FileMetadata[];
  hasSelection: boolean;
  selectedIds: ReadonlySet<string>;
  focusedKey: string | null;
  contextMenu: ContextMenuState | null;
  dragOverFolderKey: string | null;
  renamingKey: string | null;
  newFileName: string;
  getItemKey: (item: FileMetadata) => string;
  onNewFileNameChange: (value: string) => void;
  onRenameSubmit: (item: FileMetadata, isFolder: boolean) => void;
  onRenameCancel: () => void;
  onFocusItem: (key: string) => void;
  onToggleSelect: (itemId: string, shiftKey?: boolean) => void;
  onCheckboxMouseDown: (shiftKey: boolean) => void;
  onCheckboxChange: (item: FileMetadata, e: ChangeEvent<HTMLInputElement>) => void;
  onFolderClick: (folder: FileMetadata) => void;
  onPreview: (file: FileMetadata) => void;
  onToggleInspector: (item: FileMetadata) => void;
  onToggleStarred: (item: FileMetadata, e: ReactMouseEvent) => void;
  onOpenVersionHistory: (file: FileMetadata) => void;
  onRestore: (file: FileMetadata) => void;
  onDelete: (file: FileMetadata) => void;
  onRowContextMenu: (e: ReactMouseEvent, item: FileMetadata) => void;
  onMoreButtonClick: (e: ReactMouseEvent<HTMLButtonElement>, item: FileMetadata) => void;
  onDragStart: (e: DragEvent, file: FileMetadata) => void;
  onDragOverFolder: (e: DragEvent, folderKey: string) => void;
  onDragLeaveFolder: (e: DragEvent, folderKey: string) => void;
  onDropOnFolder: (e: DragEvent, targetFolder: FileMetadata) => void;
}

export interface FileListTableViewProps extends FileListViewSharedProps {
  sortKey: SortKey;
  sortDir: SortDir;
  selectableCount: number;
  allSelected: boolean;
  someSelected: boolean;
  selectAllRef: RefObject<HTMLInputElement | null>;
  onSelectAll: () => void;
  onSortClick: (key: SortKey) => void;
}

export function FileListTableView({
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
  sortKey,
  sortDir,
  selectableCount,
  allSelected,
  someSelected,
  selectAllRef,
  getItemKey,
  onSelectAll,
  onSortClick,
  onNewFileNameChange,
  onRenameSubmit,
  onRenameCancel,
  onFocusItem,
  onToggleSelect,
  onCheckboxMouseDown,
  onCheckboxChange,
  onFolderClick,
  onPreview,
  onToggleInspector,
  onToggleStarred,
  onOpenVersionHistory,
  onRestore,
  onDelete,
  onRowContextMenu,
  onMoreButtonClick,
  onDragStart,
  onDragOverFolder,
  onDragLeaveFolder,
  onDropOnFolder,
}: FileListTableViewProps) {
  const firstRowKey =
    sortedFolders.length > 0
      ? getItemKey(sortedFolders[0])
      : sortedFiles.length > 0
        ? getItemKey(sortedFiles[0])
        : null;

  const hasValidFocusedKey =
    focusedKey !== null &&
    (sortedFolders.some((f) => getItemKey(f) === focusedKey) ||
      sortedFiles.some((f) => getItemKey(f) === focusedKey));

  const rovingFocusKey = hasValidFocusedKey ? focusedKey : firstRowKey;

  const renderSortArrow = (key: SortKey) =>
    sortKey === key ? (
      <span className={styles.sortArrow} aria-hidden="true">
        {sortDir === 'asc' ? '↑' : '↓'}
      </span>
    ) : null;

  return (
    <div
      className={`${styles.table} ${hasSelection ? styles.selectionActive : ''}`}
      role="table"
      aria-label="Files"
    >
      <div className={styles.tableHeader} role="row">
        <div
          className={styles.colNameHeader}
          role="columnheader"
          aria-sort={sortKey === 'name' ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}
        >
          {selectableCount > 0 ? (
            <label
              className={`${styles.rowCheckbox} ${styles.headerCheckbox}`}
              onClick={(e) => e.stopPropagation()}
            >
              <input
                ref={selectAllRef}
                type="checkbox"
                checked={allSelected}
                onChange={onSelectAll}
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
            onClick={() => onSortClick('name')}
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
            onClick={() => onSortClick('modified')}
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
            onClick={() => onSortClick('size')}
            aria-pressed={sortKey === 'size'}
          >
            <span>Size</span>
            {renderSortArrow('size')}
          </button>
        </div>
        <div className={styles.colActions} role="columnheader">
          <span className="srOnly">Actions</span>
        </div>
      </div>

      {/* Folders */}
      {sortedFolders.map((folder) => {
        const folderKey = getItemKey(folder);
        const isRenaming = renamingKey === folderKey;
        const selectable = hasValidId(folder);
        const isSelected = selectable && selectedIds.has(folder.id);
        const isFocused = focusedKey === folderKey;
        const isRowFocusable = rovingFocusKey === folderKey;
        const isMenuOpen = contextMenu ? getItemKey(contextMenu.item) === folderKey : false;
        const isDragOver = dragOverFolderKey === folderKey;

        return (
          <div
            key={folderKey}
            data-item-key={folderKey}
            role="row"
            tabIndex={isRowFocusable ? 0 : -1}
            className={`${styles.fileRow} ${isSelected ? styles.selectedRow : ''} ${isFocused ? styles.focusedRow : ''} ${isMenuOpen ? styles.menuOpenRow : ''} ${isDragOver ? styles.dragOverRow : ''}`}
            onFocus={() => onFocusItem(folderKey)}
            onKeyDown={(e) => {
              if (isRenaming || e.target !== e.currentTarget) return;
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                e.stopPropagation();
                onFocusItem(folderKey);
                if (mode === 'trash') {
                  onToggleInspector(folder);
                } else {
                  onFolderClick(folder);
                }
              }
            }}
            onDragOver={mode === 'trash' ? undefined : (e) => onDragOverFolder(e, folderKey)}
            onDragLeave={mode === 'trash' ? undefined : (e) => onDragLeaveFolder(e, folderKey)}
            onDrop={mode === 'trash' ? undefined : (e) => onDropOnFolder(e, folder)}
            onContextMenu={(e) => onRowContextMenu(e, folder)}
          >
            <div
              role="cell"
              className={styles.fileInfo}
              onClick={(e) => {
                if (isRenaming) return;
                onFocusItem(folderKey);
                if (e.shiftKey && selectable) {
                  onToggleSelect(folder.id, true);
                  return;
                }
                if (mode === 'trash') {
                  onToggleInspector(folder);
                } else {
                  onFolderClick(folder);
                }
              }}
              style={{ cursor: 'pointer' }}
            >
              {selectable ? (
                <label
                  className={`${styles.rowCheckbox} ${isSelected ? styles.rowCheckboxVisible : ''}`}
                  onMouseDown={(e) => onCheckboxMouseDown(e.shiftKey)}
                  onClick={(e) => e.stopPropagation()}
                >
                  <input
                    type="checkbox"
                    checked={isSelected}
                    onChange={(e) => onCheckboxChange(folder, e)}
                    aria-label={`Select folder ${folder.original_name}`}
                  />
                  <span className={styles.checkmark} />
                </label>
              ) : (
                <div className={styles.checkboxSpacer} />
              )}

              <div className={`${styles.fileIcon} ${styles.folderIcon}`}>
                <svg width="22" height="22" viewBox="0 0 24 24" fill="currentColor" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
                  <path d="M2.5 6.5A2.5 2.5 0 0 1 5 4h4.172a2 2 0 0 1 1.414.586l1.328 1.328A1 1 0 0 0 12.621 6.2H19a2.5 2.5 0 0 1 2.5 2.5v8.8A2.5 2.5 0 0 1 19 20H5a2.5 2.5 0 0 1-2.5-2.5v-11Z" />
                </svg>
              </div>
              <div className={styles.fileName}>
                {isRenaming ? (
                  <InlineRenameInput
                    value={newFileName}
                    onChange={onNewFileNameChange}
                    onSubmit={() => onRenameSubmit(folder, true)}
                    onCancel={onRenameCancel}
                    showActionButtons
                  />
                ) : (
                  <>
                    <span className={styles.name}>{folder.original_name}</span>
                    <span className={styles.mobileMeta}>Folder</span>
                  </>
                )}
              </div>
            </div>
            <div role="cell" className={styles.cellModified}>{formatShortDate(folder.updated_at || folder.created_at)}</div>
            <div role="cell" className={styles.cellSize}>—</div>
            <div role="cell" className={styles.fileActions}>
              {mode === 'trash' ? (
                <>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onRestore(folder);
                    }}
                    title="Restore"
                    aria-label={`Restore ${folder.original_name}`}
                  >
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
                      <path d="M4 14h6v6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                      <path d="M20 10c0-4.418-3.582-8-8-8-3.333 0-6.188 2.045-7.355 5.03L4 14" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                    </svg>
                  </button>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onDelete(folder);
                    }}
                    title="Delete Permanently"
                    aria-label={`Delete ${folder.original_name} permanently`}
                    className={styles.danger}
                  >
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
                      <path d="M3 6H5H21" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                      <path d="M8 6V4C8 3.46957 8.21071 2.96086 8.58579 2.58579C8.96086 2.21071 9.46957 2 10 2H14C14.5304 2 15.0391 2.21071 15.4142 2.58579C15.7893 2.96086 16 3.46957 16 4V6M19 6V20C19 20.5304 18.7893 21.0391 18.4142 21.4142C18.0391 21.7893 17.5304 22 17 22H7C6.46957 22 5.96086 21.7893 5.58579 21.4142C5.21071 21.0391 5 20.5304 5 20V6H19Z" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                      <path d="M10 11L14 15" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                      <path d="M14 11L10 15" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                    </svg>
                  </button>
                  <button
                    type="button"
                    onClick={(e) => onMoreButtonClick(e, folder)}
                    title="More actions"
                    aria-label={`More actions for ${folder.original_name}`}
                    aria-haspopup="menu"
                    aria-expanded={isMenuOpen}
                  >
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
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
                      onToggleInspector(folder);
                    }}
                    title="Inspect"
                    aria-label={`Inspect ${folder.original_name}`}
                  >
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <circle cx="12" cy="12" r="10" />
                      <line x1="12" y1="16" x2="12" y2="12" />
                      <line x1="12" y1="8" x2="12.01" y2="8" />
                    </svg>
                  </button>
                  <button
                    type="button"
                    onClick={(e) => onToggleStarred(folder, e)}
                    title={folder.is_starred ? 'Remove from favorites' : 'Add to favorites'}
                    aria-label={folder.is_starred ? `Remove ${folder.original_name} from favorites` : `Add ${folder.original_name} to favorites`}
                    className={folder.is_starred ? styles.starred : ''}
                  >
                    <svg width="16" height="16" viewBox="0 0 24 24" fill={folder.is_starred ? 'currentColor' : 'none'} stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
                    </svg>
                  </button>
                  <button
                    type="button"
                    onClick={(e) => onMoreButtonClick(e, folder)}
                    title="More actions"
                    aria-label={`More actions for ${folder.original_name}`}
                    aria-haspopup="menu"
                    aria-expanded={isMenuOpen}
                  >
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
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

      {/* Files */}
      {sortedFiles.map((file) => {
        const fileKey = getItemKey(file);
        const isRenaming = renamingKey === fileKey;
        const isSelected = selectedIds.has(file.id);
        const isFocused = focusedKey === fileKey;
        const isRowFocusable = rovingFocusKey === fileKey;
        const isMenuOpen = contextMenu ? getItemKey(contextMenu.item) === fileKey : false;

        return (
          <div
            key={file.id}
            data-item-key={fileKey}
            role="row"
            tabIndex={isRowFocusable ? 0 : -1}
            className={`${styles.fileRow} ${isSelected ? styles.selectedRow : ''} ${isFocused ? styles.focusedRow : ''} ${isMenuOpen ? styles.menuOpenRow : ''}`}
            draggable={!isRenaming}
            onFocus={() => onFocusItem(fileKey)}
            onKeyDown={(e) => {
              if (isRenaming || e.target !== e.currentTarget) return;
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                e.stopPropagation();
                onFocusItem(fileKey);
                onPreview(file);
              }
            }}
            onDragStart={(e) => onDragStart(e, file)}
            onContextMenu={(e) => onRowContextMenu(e, file)}
          >
            <div
              role="cell"
              className={styles.fileInfo}
              onClick={(e) => {
                if (isRenaming) return;
                onFocusItem(fileKey);
                if (e.shiftKey) {
                  onToggleSelect(file.id, true);
                  return;
                }
                onPreview(file);
              }}
              style={{ cursor: 'pointer' }}
            >
              <label
                className={`${styles.rowCheckbox} ${isSelected ? styles.rowCheckboxVisible : ''}`}
                onMouseDown={(e) => onCheckboxMouseDown(e.shiftKey)}
                onClick={(e) => e.stopPropagation()}
              >
                <input
                  type="checkbox"
                  checked={isSelected}
                  onChange={(e) => onCheckboxChange(file, e)}
                  aria-label={`Select ${file.original_name}`}
                />
                <span className={styles.checkmark} />
              </label>

              <FileRowThumb file={file} />

              <div className={styles.fileName}>
                {isRenaming ? (
                  <InlineRenameInput
                    value={newFileName}
                    onChange={onNewFileNameChange}
                    onSubmit={() => onRenameSubmit(file, false)}
                    onCancel={onRenameCancel}
                    showActionButtons
                  />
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
            <div role="cell" className={styles.cellModified}>{formatShortDate(file.updated_at || file.created_at)}</div>
            <div role="cell" className={styles.cellSize}>{fileService.formatFileSize(file.size)}</div>
            <div role="cell" className={styles.fileActions}>
              {mode === 'trash' ? (
                <>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onRestore(file);
                    }}
                    title="Restore"
                    aria-label={`Restore ${file.original_name}`}
                  >
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
                      <path d="M4 14h6v6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                      <path d="M20 10c0-4.418-3.582-8-8-8-3.333 0-6.188 2.045-7.355 5.03L4 14" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                    </svg>
                  </button>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      onDelete(file);
                    }}
                    title="Delete Permanently"
                    aria-label={`Delete ${file.original_name} permanently`}
                    className={styles.danger}
                  >
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
                      <path d="M3 6H5H21" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                      <path d="M8 6V4C8 3.46957 8.21071 2.96086 8.58579 2.58579C8.96086 2.21071 9.46957 2 10 2H14C14.5304 2 15.0391 2.21071 15.4142 2.58579C15.7893 2.96086 16 3.46957 16 4V6M19 6V20C19 20.5304 18.7893 21.0391 18.4142 21.4142C18.0391 21.7893 17.5304 22 17 22H7C6.46957 22 5.96086 21.7893 5.58579 21.4142C5.21071 21.0391 5 20.5304 5 20V6H19Z" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                      <path d="M10 11L14 15" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                      <path d="M14 11L10 15" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                    </svg>
                  </button>
                  <button
                    type="button"
                    onClick={(e) => onMoreButtonClick(e, file)}
                    title="More actions"
                    aria-label={`More actions for ${file.original_name}`}
                    aria-haspopup="menu"
                    aria-expanded={isMenuOpen}
                  >
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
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
                      onToggleInspector(file);
                    }}
                    title="Inspect"
                    aria-label={`Inspect ${file.original_name}`}
                  >
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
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
                        onOpenVersionHistory(file);
                      }}
                      title="Version history"
                      aria-label={`Version history for ${file.original_name}`}
                    >
                      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                        <circle cx="12" cy="12" r="9" />
                        <polyline points="12 7 12 12 15 14" />
                      </svg>
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={(e) => onToggleStarred(file, e)}
                    title={file.is_starred ? 'Remove from favorites' : 'Add to favorites'}
                    aria-label={file.is_starred ? `Remove ${file.original_name} from favorites` : `Add ${file.original_name} to favorites`}
                    className={file.is_starred ? styles.starred : ''}
                  >
                    <svg width="16" height="16" viewBox="0 0 24 24" fill={file.is_starred ? 'currentColor' : 'none'} stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
                    </svg>
                  </button>
                  <button
                    type="button"
                    onClick={(e) => onMoreButtonClick(e, file)}
                    title="More actions"
                    aria-label={`More actions for ${file.original_name}`}
                    aria-haspopup="menu"
                    aria-expanded={isMenuOpen}
                  >
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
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
  );
}

export function FileListGridView({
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
  onNewFileNameChange,
  onRenameSubmit,
  onRenameCancel,
  onFocusItem,
  onToggleSelect,
  onCheckboxMouseDown,
  onCheckboxChange,
  onFolderClick,
  onPreview,
  onToggleInspector,
  onToggleStarred,
  onOpenVersionHistory,
  onRestore,
  onDelete,
  onRowContextMenu,
  onMoreButtonClick,
  onDragStart,
  onDragOverFolder,
  onDragLeaveFolder,
  onDropOnFolder,
}: FileListViewSharedProps) {
  return (
    <div
      role="list"
      aria-label="Files"
      className={`${styles.gridContainer} ${hasSelection ? styles.selectionActive : ''}`}
    >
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
            role="listitem"
            className={`${styles.gridCard} ${isSelected ? styles.gridCardSelected : ''} ${isFocused ? styles.gridCardFocused : ''} ${isMenuOpen ? styles.gridCardMenuOpen : ''} ${isDragOver ? styles.gridCardDragOver : ''}`}
            onDragOver={mode === 'trash' ? undefined : (e) => onDragOverFolder(e, folderKey)}
            onDragLeave={mode === 'trash' ? undefined : (e) => onDragLeaveFolder(e, folderKey)}
            onDrop={mode === 'trash' ? undefined : (e) => onDropOnFolder(e, folder)}
            onContextMenu={(e) => onRowContextMenu(e, folder)}
          >
            <button
              type="button"
              data-item-key={folderKey}
              className={styles.gridCardTrigger}
              aria-label={isRenaming ? `Open folder ${folder.original_name}` : undefined}
              onFocus={() => onFocusItem(folderKey)}
              onKeyDown={(e) => {
                if (isRenaming || e.target !== e.currentTarget) return;
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  e.stopPropagation();
                  onFocusItem(folderKey);
                  if (mode === 'trash') {
                    onToggleInspector(folder);
                  } else {
                    onFolderClick(folder);
                  }
                }
              }}
              onClick={(e) => {
                if (isRenaming) return;
                onFocusItem(folderKey);
                if (e.shiftKey && selectable) {
                  onToggleSelect(folder.id, true);
                  return;
                }
                if (mode === 'trash') {
                  onToggleInspector(folder);
                } else {
                  onFolderClick(folder);
                }
              }}
            >
              <div className={styles.gridTop}>
                <div className={`${styles.gridPreviewArea} ${styles.gridFolderArea}`}>
                  <svg width="44" height="44" viewBox="0 0 24 24" fill="currentColor" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
                    <path d="M2.5 6.5A2.5 2.5 0 0 1 5 4h4.172a2 2 0 0 1 1.414.586l1.328 1.328A1 1 0 0 0 12.621 6.2H19a2.5 2.5 0 0 1 2.5 2.5v8.8A2.5 2.5 0 0 1 19 20H5a2.5 2.5 0 0 1-2.5-2.5v-11Z" />
                  </svg>
                </div>
              </div>

              {!isRenaming && (
                <div className={styles.gridFooter}>
                  <div className={styles.gridTitle} title={folder.original_name}>
                    {folder.original_name}
                  </div>
                  <div className={styles.gridMeta}>
                    <span>Folder</span>
                    <span className={styles.metaDot}>·</span>
                    <span>{formatShortDate(folder.updated_at || folder.created_at)}</span>
                  </div>
                </div>
              )}
            </button>

            {isRenaming && (
              <div className={styles.gridFooter}>
                <InlineRenameInput
                  value={newFileName}
                  onChange={onNewFileNameChange}
                  onSubmit={() => onRenameSubmit(folder, true)}
                  onCancel={onRenameCancel}
                />
              </div>
            )}

            {selectable && (
              <label
                className={`${styles.rowCheckbox} ${styles.gridCheckbox} ${isSelected ? styles.rowCheckboxVisible : ''}`}
                onMouseDown={(e) => onCheckboxMouseDown(e.shiftKey)}
                onClick={(e) => e.stopPropagation()}
              >
                <input
                  type="checkbox"
                  checked={isSelected}
                  onChange={(e) => onCheckboxChange(folder, e)}
                  aria-label={`Select folder ${folder.original_name}`}
                />
                <span className={styles.checkmark} />
              </label>
            )}

            <div className={styles.gridOverlayActions}>
              {mode === 'trash' ? (
                <>
                  <button
                    type="button"
                    className={styles.gridIconBtn}
                    onClick={(e) => {
                      e.stopPropagation();
                      onRestore(folder);
                    }}
                    title="Restore"
                    aria-label={`Restore ${folder.original_name}`}
                  >
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <path d="M4 14h6v6" />
                      <path d="M20 10c0-4.418-3.582-8-8-8-3.333 0-6.188 2.045-7.355 5.03L4 14" />
                    </svg>
                  </button>
                  <button
                    type="button"
                    className={styles.gridIconBtn}
                    onClick={(e) => {
                      e.stopPropagation();
                      onDelete(folder);
                    }}
                    title="Delete Permanently"
                    aria-label={`Delete ${folder.original_name} permanently`}
                  >
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <path d="M3 6h18" />
                      <path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
                      <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6" />
                    </svg>
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  className={`${styles.gridIconBtn} ${folder.is_starred ? styles.gridStarred : ''}`}
                  onClick={(e) => onToggleStarred(folder, e)}
                  title={folder.is_starred ? 'Remove from favorites' : 'Add to favorites'}
                  aria-label={folder.is_starred ? `Remove ${folder.original_name} from favorites` : `Add ${folder.original_name} to favorites`}
                >
                  <svg width="13" height="13" viewBox="0 0 24 24" fill={folder.is_starred ? 'currentColor' : 'none'} stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                    <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
                  </svg>
                </button>
              )}
              <button
                type="button"
                className={styles.gridIconBtn}
                onClick={(e) => onMoreButtonClick(e, folder)}
                title="More actions"
                aria-label={`More actions for ${folder.original_name}`}
                aria-haspopup="menu"
                aria-expanded={isMenuOpen}
              >
                <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                  <circle cx="5" cy="12" r="2" />
                  <circle cx="12" cy="12" r="2" />
                  <circle cx="19" cy="12" r="2" />
                </svg>
              </button>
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
            role="listitem"
            className={`${styles.gridCard} ${isSelected ? styles.gridCardSelected : ''} ${isFocused ? styles.gridCardFocused : ''} ${isMenuOpen ? styles.gridCardMenuOpen : ''}`}
            draggable={!isRenaming}
            onDragStart={(e) => onDragStart(e, file)}
            onContextMenu={(e) => onRowContextMenu(e, file)}
          >
            <button
              type="button"
              data-item-key={fileKey}
              className={styles.gridCardTrigger}
              aria-label={isRenaming ? `Open ${file.original_name}` : undefined}
              onFocus={() => onFocusItem(fileKey)}
              onKeyDown={(e) => {
                if (isRenaming || e.target !== e.currentTarget) return;
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  e.stopPropagation();
                  onFocusItem(fileKey);
                  onPreview(file);
                }
              }}
              onClick={(e) => {
                if (isRenaming) return;
                onFocusItem(fileKey);
                if (e.shiftKey) {
                  onToggleSelect(file.id, true);
                  return;
                }
                onPreview(file);
              }}
            >
              <div className={styles.gridTop}>
                <GridCardMedia file={file} />
              </div>

              {!isRenaming && (
                <div className={styles.gridFooter}>
                  <div className={styles.gridTitle} title={file.original_name}>
                    {file.original_name}
                  </div>
                  <div className={styles.gridMeta}>
                    <span className={styles.gridSize}>{fileService.formatFileSize(file.size)}</span>
                    <span className={styles.metaDot}>·</span>
                    <span>{formatShortDate(file.updated_at || file.created_at)}</span>
                  </div>
                </div>
              )}
            </button>

            {isRenaming && (
              <div className={styles.gridFooter}>
                <InlineRenameInput
                  value={newFileName}
                  onChange={onNewFileNameChange}
                  onSubmit={() => onRenameSubmit(file, false)}
                  onCancel={onRenameCancel}
                />
              </div>
            )}

            <label
              className={`${styles.rowCheckbox} ${styles.gridCheckbox} ${isSelected ? styles.rowCheckboxVisible : ''}`}
              onMouseDown={(e) => onCheckboxMouseDown(e.shiftKey)}
              onClick={(e) => e.stopPropagation()}
            >
              <input
                type="checkbox"
                checked={isSelected}
                onChange={(e) => onCheckboxChange(file, e)}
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
                    onOpenVersionHistory(file);
                  }}
                  title="Version history"
                  aria-label={`Version history for ${file.original_name}`}
                >
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                    <circle cx="12" cy="12" r="9" />
                    <polyline points="12 7 12 12 15 14" />
                  </svg>
                </button>
              )}
              {mode !== 'trash' && (
                <button
                  type="button"
                  className={`${styles.gridIconBtn} ${file.is_starred ? styles.gridStarred : ''}`}
                  onClick={(e) => onToggleStarred(file, e)}
                  title={file.is_starred ? 'Remove from favorites' : 'Add to favorites'}
                  aria-label={file.is_starred ? `Remove ${file.original_name} from favorites` : `Add ${file.original_name} to favorites`}
                >
                  <svg width="13" height="13" viewBox="0 0 24 24" fill={file.is_starred ? 'currentColor' : 'none'} stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                    <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" />
                  </svg>
                </button>
              )}
              <button
                type="button"
                className={styles.gridIconBtn}
                onClick={(e) => onMoreButtonClick(e, file)}
                title="More actions"
                aria-label={`More actions for ${file.original_name}`}
                aria-haspopup="menu"
                aria-expanded={isMenuOpen}
              >
                <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                  <circle cx="5" cy="12" r="2" />
                  <circle cx="12" cy="12" r="2" />
                  <circle cx="19" cy="12" r="2" />
                </svg>
              </button>
            </div>
          </div>
        );
      })}
    </div>
  );
}
