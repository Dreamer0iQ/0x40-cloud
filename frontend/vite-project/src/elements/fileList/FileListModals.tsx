import type { FileMetadata } from '../../types/file';
import styles from './fileList.module.scss';
import FilePreview from '../filePreview/filePreview';
import ShareModal from '../shareModal/ShareModal';
import DropBoxModal from '../dropBoxModal/DropBoxModal';
import VersionHistoryModal from '../versionHistoryModal/VersionHistoryModal';
import MoveCopyModal from '../moveCopyModal/MoveCopyModal';
import FileInspector from '../fileInspector/FileInspector';
import PQDecryptModal from '../pqDecryptModal/PQDecryptModal';
import {
  isFolderItem,
  type FileListMode,
  type MoveCopyState,
  type ShareTarget,
} from './fileListHelpers';

export interface InlineRenameInputProps {
  value: string;
  onChange: (value: string) => void;
  onSubmit: () => void;
  onCancel: () => void;
  showActionButtons?: boolean;
}

export function InlineRenameInput({
  value,
  onChange,
  onSubmit,
  onCancel,
  showActionButtons = false,
}: InlineRenameInputProps) {
  return (
    <div className={styles.renameInput} onClick={(e) => e.stopPropagation()}>
      <input
        type="text"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => {
          e.stopPropagation();
          if (e.key === 'Enter') onSubmit();
          if (e.key === 'Escape') onCancel();
        }}
        autoFocus
      />
      {showActionButtons && (
        <>
          <button type="button" onClick={onSubmit} className={styles.saveBtn} title="Save">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
              <polyline points="20 6 9 17 4 12" />
            </svg>
          </button>
          <button type="button" onClick={onCancel} className={styles.cancelBtn} title="Cancel">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
              <path d="M18 6L6 18M6 6L18 18" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </button>
        </>
      )}
    </div>
  );
}

export interface FileListBatchBarProps {
  mode: FileListMode;
  selectedCount: number;
  totalSelectableCount: number;
  allSelected: boolean;
  batchLoading: boolean;
  onToggleSelectAll: () => void;
  onBatchDownload: () => void;
  onBatchMove: () => void;
  onBatchCopy: () => void;
  onBatchDelete: () => void;
  onBatchRestore: () => void;
  onBatchPermanentDelete: () => void;
  onClearSelection: () => void;
}

export function FileListBatchBar({
  mode,
  selectedCount,
  totalSelectableCount,
  allSelected,
  batchLoading,
  onToggleSelectAll,
  onBatchDownload,
  onBatchMove,
  onBatchCopy,
  onBatchDelete,
  onBatchRestore,
  onBatchPermanentDelete,
  onClearSelection,
}: FileListBatchBarProps) {
  if (selectedCount === 0) return null;

  return (
    <div className={styles.batchBar}>
      <div className={styles.batchInfo}>
        <span className={styles.batchCount}>{selectedCount} selected</span>
        {totalSelectableCount > 1 && (
          <button
            type="button"
            className={styles.batchTextBtn}
            onClick={onToggleSelectAll}
            disabled={batchLoading}
          >
            {allSelected ? 'Deselect all' : `Select all (${totalSelectableCount})`}
          </button>
        )}
      </div>

      <div className={styles.batchActions}>
        {mode === 'trash' ? (
          <>
            <button
              type="button"
              className={styles.batchPrimaryBtn}
              onClick={onBatchRestore}
              disabled={batchLoading}
            >
              Restore
            </button>
            <button
              type="button"
              className={styles.batchDangerBtn}
              onClick={onBatchPermanentDelete}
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
              onClick={onBatchDownload}
              disabled={batchLoading}
            >
              Download ZIP
            </button>
            <button
              type="button"
              className={styles.batchSecondaryBtn}
              onClick={onBatchMove}
              disabled={batchLoading}
            >
              Move
            </button>
            <button
              type="button"
              className={styles.batchSecondaryBtn}
              onClick={onBatchCopy}
              disabled={batchLoading}
            >
              Copy
            </button>
            <button
              type="button"
              className={styles.batchDangerBtn}
              onClick={onBatchDelete}
              disabled={batchLoading}
            >
              Delete
            </button>
          </>
        )}
        <button
          type="button"
          className={styles.batchCloseBtn}
          onClick={onClearSelection}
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
  );
}

export interface FileListModalsProps {
  mode: FileListMode;
  currentPath: string;
  sortedFiles: FileMetadata[];
  inspectorItem: FileMetadata | null;
  decryptFile: FileMetadata | null;
  previewFile: FileMetadata | null;
  moveCopyState: MoveCopyState | null;
  shareTarget: ShareTarget | null;
  dropBoxFolderPath: string | null;
  historyFile: FileMetadata | null;
  onCloseInspector: () => void;
  onDownloadFile: (file: FileMetadata) => void;
  onDownloadFolder: (folder: FileMetadata) => void;
  onShareFile: (file: FileMetadata) => void;
  onShareFolder: (folder: FileMetadata) => void;
  onOpenVersions: (file: FileMetadata) => void;
  onToggleStar: (item: FileMetadata) => void;
  onDelete: (item: FileMetadata) => void;
  onOpenDecrypt: (file: FileMetadata) => void;
  onCloseDecrypt: () => void;
  onNavigatePreview: (nextFile: FileMetadata) => void;
  onFilesUpdated: () => void;
  onClosePreview: () => void;
  onCloseMoveCopy: () => void;
  onConfirmMoveCopy: (targetPath: string) => Promise<void>;
  onCloseShare: () => void;
  onCloseDropBox: () => void;
  onCloseHistory: () => void;
}

export default function FileListModals({
  mode,
  currentPath,
  sortedFiles,
  inspectorItem,
  decryptFile,
  previewFile,
  moveCopyState,
  shareTarget,
  dropBoxFolderPath,
  historyFile,
  onCloseInspector,
  onDownloadFile,
  onDownloadFolder,
  onShareFile,
  onShareFolder,
  onOpenVersions,
  onToggleStar,
  onDelete,
  onOpenDecrypt,
  onCloseDecrypt,
  onNavigatePreview,
  onFilesUpdated,
  onClosePreview,
  onCloseMoveCopy,
  onConfirmMoveCopy,
  onCloseShare,
  onCloseDropBox,
  onCloseHistory,
}: FileListModalsProps) {
  return (
    <>
      {/* Slide-over File Inspector */}
      <FileInspector
        file={inspectorItem}
        onClose={onCloseInspector}
        onDownload={(item) =>
          isFolderItem(item) ? onDownloadFolder(item) : onDownloadFile(item)
        }
        onShare={
          mode !== 'trash' && inspectorItem && !inspectorItem.is_e2ee
            ? (item) => (isFolderItem(item) ? onShareFolder(item) : onShareFile(item))
            : undefined
        }
        onOpenVersions={mode !== 'trash' ? onOpenVersions : undefined}
        onToggleStar={mode !== 'trash' ? onToggleStar : undefined}
        onDelete={onDelete}
        onDecryptInBrowser={onOpenDecrypt}
      />

      {decryptFile && <PQDecryptModal file={decryptFile} onClose={onCloseDecrypt} />}

      {previewFile && (
        <FilePreview
          file={previewFile}
          files={sortedFiles}
          onNavigate={onNavigatePreview}
          onFileUpdated={onFilesUpdated}
          onClose={onClosePreview}
        />
      )}

      <MoveCopyModal
        isOpen={!!moveCopyState}
        mode={moveCopyState?.mode ?? 'move'}
        itemCount={moveCopyState?.ids.length ?? 0}
        itemLabel={moveCopyState?.itemLabel}
        currentPath={currentPath}
        onClose={onCloseMoveCopy}
        onConfirm={onConfirmMoveCopy}
      />

      <ShareModal
        isOpen={!!shareTarget}
        onClose={onCloseShare}
        file={shareTarget?.file ?? null}
        folderPath={shareTarget?.folderPath ?? null}
        folderName={shareTarget?.folderName ?? null}
      />

      <DropBoxModal
        isOpen={!!dropBoxFolderPath}
        onClose={onCloseDropBox}
        defaultFolderPath={dropBoxFolderPath || '/'}
      />

      <VersionHistoryModal
        isOpen={!!historyFile}
        onClose={onCloseHistory}
        file={historyFile}
        onRestored={onFilesUpdated}
      />
    </>
  );
}
