import type { FileMetadata } from '../../types/file';
import { normalizePath } from '../../utils/pathUtils';

export type FileListMode = 'storage' | 'favourites' | 'trash';
export type ViewMode = 'list' | 'grid';
export type SortKey = 'name' | 'modified' | 'size';
export type SortDir = 'asc' | 'desc';
export type FileVisualKind = 'folder' | 'e2ee' | 'image' | 'audio' | 'video' | 'file';

export interface ShareTarget {
  file?: FileMetadata | null;
  folderPath?: string | null;
  folderName?: string | null;
}

export interface ContextMenuState {
  item: FileMetadata;
  x: number;
  y: number;
  triggerEl?: HTMLElement | null;
}

export interface MoveCopyState {
  mode: 'move' | 'copy';
  ids: string[];
  itemLabel?: string;
}

export const VIEW_MODE_STORAGE_KEY = '0x40_view_mode';
export const ZERO_UUID = '00000000-0000-0000-0000-000000000000';
export const IMAGE_THUMB_EXTS = new Set([
  'jpg',
  'jpeg',
  'png',
  'gif',
  'webp',
  'svg',
  'bmp',
  'avif',
]);
export const MAX_GRID_STREAM_THUMB_BYTES = 10 * 1024 * 1024;
export const MAX_NON_STREAMABLE_PREVIEW_BYTES = 25 * 1024 * 1024;

export function isFolderItem(item: FileMetadata): boolean {
  return item.mime_type === 'inode/directory';
}

export function hasValidId(item: FileMetadata): boolean {
  return Boolean(item.id && item.id !== ZERO_UUID);
}

export function readStoredViewMode(): ViewMode {
  try {
    return localStorage.getItem(VIEW_MODE_STORAGE_KEY) === 'grid' ? 'grid' : 'list';
  } catch {
    return 'list';
  }
}

export function writeStoredViewMode(mode: ViewMode): void {
  try {
    localStorage.setItem(VIEW_MODE_STORAGE_KEY, mode);
  } catch {
    // ignore storage quota/privacy errors
  }
}

export function formatShortDate(dateStr?: string): string {
  if (!dateStr) return '—';
  const d = new Date(dateStr);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
}

export function getTimestamp(item: FileMetadata): number {
  const raw = item.updated_at || item.created_at;
  if (!raw) return 0;
  const ts = new Date(raw).getTime();
  return Number.isNaN(ts) ? 0 : ts;
}

export function getFileExtension(filename: string): string {
  const base = filename.split('/').pop() || filename;
  const lower = base.toLowerCase();
  if (lower === 'dockerfile' || lower === 'makefile') return lower;
  const dot = lower.lastIndexOf('.');
  return dot >= 0 ? lower.slice(dot + 1) : '';
}

export function isWebImageFile(file: FileMetadata): boolean {
  const ext = getFileExtension(file.original_name);
  const mime = (file.mime_type || '').toLowerCase();
  return IMAGE_THUMB_EXTS.has(ext) || mime.startsWith('image/');
}

export function classifyFileVisualKind(item: FileMetadata): FileVisualKind {
  if (isFolderItem(item)) return 'folder';
  if (item.is_e2ee) return 'e2ee';
  const mime = (item.mime_type || '').toLowerCase();
  if (mime.startsWith('audio/')) return 'audio';
  if (mime.startsWith('video/')) return 'video';
  if (isWebImageFile(item)) return 'image';
  return 'file';
}

export function getGridExtensionBadge(filename: string): string {
  return (getFileExtension(filename) || 'FILE').toUpperCase();
}

export function shouldUseStreamImageThumbnail(file: FileMetadata): boolean {
  if (file.is_e2ee || file.has_thumbnail) return false;
  return isWebImageFile(file) && file.size <= MAX_GRID_STREAM_THUMB_BYTES;
}

export function buildFolderPath(folder: FileMetadata, currentPath: string): string {
  const base =
    folder.virtual_path && folder.virtual_path !== '/'
      ? normalizePath(folder.virtual_path)
      : normalizePath(currentPath);
  return normalizePath(
    base === '/' ? `/${folder.original_name}/` : `${base}${folder.original_name}/`
  );
}

export function getItemKey(item: FileMetadata, currentPath: string): string {
  return isFolderItem(item)
    ? `folder:${buildFolderPath(item, currentPath)}`
    : `file:${item.id}`;
}

export function partitionEntries(
  entries: FileMetadata[],
  currentPath: string
): { folders: FileMetadata[]; files: FileMetadata[] } {
  const uniqueFoldersMap = new Map<string, FileMetadata>();
  const filesOnly: FileMetadata[] = [];

  entries.forEach((entry) => {
    if (isFolderItem(entry)) {
      const folderKey = buildFolderPath(entry, currentPath);
      if (!uniqueFoldersMap.has(folderKey)) {
        uniqueFoldersMap.set(folderKey, entry);
      }
    } else {
      filesOnly.push(entry);
    }
  });

  return {
    folders: Array.from(uniqueFoldersMap.values()),
    files: filesOnly,
  };
}

export function compareFolders(
  a: FileMetadata,
  b: FileMetadata,
  sortKey: SortKey,
  sortDir: SortDir
): number {
  const dir = sortDir === 'asc' ? 1 : -1;
  if (sortKey === 'modified') {
    const diff = (getTimestamp(a) - getTimestamp(b)) * dir;
    if (diff !== 0) return diff;
  }
  const nameCmp = a.original_name.localeCompare(b.original_name, undefined, {
    numeric: true,
    sensitivity: 'base',
  });
  return sortKey === 'name' ? nameCmp * dir : nameCmp;
}

export function compareFiles(
  a: FileMetadata,
  b: FileMetadata,
  sortKey: SortKey,
  sortDir: SortDir
): number {
  const dir = sortDir === 'asc' ? 1 : -1;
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
}

export function sortFolders(
  folders: readonly FileMetadata[],
  sortKey: SortKey,
  sortDir: SortDir
): FileMetadata[] {
  return [...folders].sort((a, b) => compareFolders(a, b, sortKey, sortDir));
}

export function sortFiles(
  files: readonly FileMetadata[],
  sortKey: SortKey,
  sortDir: SortDir
): FileMetadata[] {
  return [...files].sort((a, b) => compareFiles(a, b, sortKey, sortDir));
}

export function computeNextSort(
  currentKey: SortKey,
  currentDir: SortDir,
  clickedKey: SortKey
): { sortKey: SortKey; sortDir: SortDir } {
  if (currentKey === clickedKey) {
    return { sortKey: currentKey, sortDir: currentDir === 'asc' ? 'desc' : 'asc' };
  }
  return { sortKey: clickedKey, sortDir: clickedKey === 'name' ? 'asc' : 'desc' };
}

export function computeNextSelection(
  prev: ReadonlySet<string>,
  itemId: string,
  selectableIdList: readonly string[],
  anchorId: string | null,
  shiftKey: boolean
): Set<string> {
  const next = new Set(prev);
  if (shiftKey && anchorId && anchorId !== itemId) {
    const anchorIdx = selectableIdList.indexOf(anchorId);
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
}

export function formatSummaryLabel(folderCount: number, fileCount: number): string {
  const countParts: string[] = [];
  if (folderCount > 0) {
    countParts.push(`${folderCount} ${folderCount === 1 ? 'folder' : 'folders'}`);
  }
  if (fileCount > 0) {
    countParts.push(`${fileCount} ${fileCount === 1 ? 'file' : 'files'}`);
  }
  return countParts.join(' · ');
}

export function getDownloadFilename(file: FileMetadata): string {
  return file.is_e2ee && !file.original_name.endsWith('.0x40enc')
    ? `${file.original_name}.0x40enc`
    : file.original_name;
}

export function formatMoveCopyTargetLabel(ids: readonly string[], itemLabel?: string): string {
  return ids.length === 1 && itemLabel
    ? `"${itemLabel}"`
    : `${ids.length} item${ids.length > 1 ? 's' : ''}`;
}

export function canMoveOrCopyItem(item: FileMetadata, mode: FileListMode): boolean {
  return mode !== 'trash' && hasValidId(item);
}

export function canCopyItem(item: FileMetadata, mode: FileListMode): boolean {
  return canMoveOrCopyItem(item, mode) && !item.is_e2ee;
}

export function clampContextMenuPosition(
  x: number,
  y: number,
  menuWidth: number,
  menuHeight: number,
  viewportWidth: number,
  viewportHeight: number,
  margin = 8
): { left: number; top: number } {
  const left = Math.max(margin, Math.min(x, viewportWidth - menuWidth - margin));
  const top = Math.max(margin, Math.min(y, viewportHeight - menuHeight - margin));
  return { left, top };
}
