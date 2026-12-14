import { describe, it, expect, beforeEach } from 'vitest';
import type { FileMetadata } from '../../../types/file';
import {
  MAX_GRID_STREAM_THUMB_BYTES,
  VIEW_MODE_STORAGE_KEY,
  ZERO_UUID,
  buildFolderPath,
  canCopyItem,
  canMoveOrCopyItem,
  clampContextMenuPosition,
  classifyFileVisualKind,
  computeNextSelection,
  computeNextSort,
  formatMoveCopyTargetLabel,
  formatShortDate,
  formatSummaryLabel,
  getDownloadFilename,
  getFileExtension,
  getGridExtensionBadge,
  getItemKey,
  getTimestamp,
  hasValidId,
  isFolderItem,
  partitionEntries,
  readStoredViewMode,
  shouldUseStreamImageThumbnail,
  sortFiles,
  sortFolders,
  writeStoredViewMode,
} from '../fileListHelpers';

function makeItem(overrides: Partial<FileMetadata> = {}): FileMetadata {
  return {
    id: '11111111-1111-1111-1111-111111111111',
    filename: 'stored.bin',
    original_name: 'report.pdf',
    size: 1024,
    mime_type: 'application/pdf',
    sha256: 'abc',
    virtual_path: '/',
    folder_name: '',
    created_at: '2026-01-10T10:00:00Z',
    updated_at: '2026-01-12T10:00:00Z',
    ...overrides,
  };
}

function makeFolder(overrides: Partial<FileMetadata> = {}): FileMetadata {
  return makeItem({
    id: '22222222-2222-2222-2222-222222222222',
    original_name: 'Docs',
    size: 0,
    mime_type: 'inode/directory',
    virtual_path: '/',
    ...overrides,
  });
}

describe('fileListHelpers', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  describe('path building, item keys, and entry partitioning', () => {
    it('builds normalized folder paths from currentPath and folder.virtual_path', () => {
      const rootChild = makeFolder({ original_name: 'Photos', virtual_path: '/' });
      expect(buildFolderPath(rootChild, '/')).toBe('/Photos/');
      expect(buildFolderPath(rootChild, '/Work/2026/')).toBe('/Work/2026/Photos/');

      const nestedWithExplicitPath = makeFolder({
        original_name: 'Invoices',
        virtual_path: '/Finance/Q1',
      });
      expect(buildFolderPath(nestedWithExplicitPath, '/')).toBe('/Finance/Q1/Invoices/');

      const traversalAttempt = makeFolder({
        original_name: 'safe',
        virtual_path: '/../../etc',
      });
      expect(buildFolderPath(traversalAttempt, '/')).toBe('/etc/safe/');
    });

    it('creates distinct item keys for folders and files', () => {
      const folder = makeFolder({ original_name: 'Archive', virtual_path: '/Work/' });
      const file = makeItem({ id: 'file-uuid-42', original_name: 'notes.txt' });

      expect(getItemKey(folder, '/')).toBe('folder:/Work/Archive/');
      expect(getItemKey(file, '/')).toBe('file:file-uuid-42');
    });

    it('partitions folders and files while deduplicating folders by normalized path', () => {
      const f1 = makeFolder({ id: 'f-1', original_name: 'Projects', virtual_path: '/' });
      const f1Dup = makeFolder({ id: 'f-2', original_name: 'Projects', virtual_path: '/' });
      const f2 = makeFolder({ id: 'f-3', original_name: 'Music', virtual_path: '/' });
      const doc = makeItem({ id: 'd-1', original_name: 'readme.md' });

      const { folders, files } = partitionEntries([f1, doc, f1Dup, f2], '/');
      expect(folders.map((f) => f.id)).toEqual(['f-1', 'f-3']);
      expect(files.map((f) => f.id)).toEqual(['d-1']);
    });
  });

  describe('sorting comparators', () => {
    it('sorts files by name naturally (numeric + case-insensitive) asc and desc', () => {
      const items = [
        makeItem({ id: '1', original_name: 'file10.txt' }),
        makeItem({ id: '2', original_name: 'File2.txt' }),
        makeItem({ id: '3', original_name: 'file1.txt' }),
      ];

      expect(sortFiles(items, 'name', 'asc').map((f) => f.original_name)).toEqual([
        'file1.txt',
        'File2.txt',
        'file10.txt',
      ]);
      expect(sortFiles(items, 'name', 'desc').map((f) => f.original_name)).toEqual([
        'file10.txt',
        'File2.txt',
        'file1.txt',
      ]);
    });

    it('sorts files by size with alphabetical tie-breaker and does not mutate input array', () => {
      const items = [
        makeItem({ id: '1', original_name: 'b.bin', size: 500 }),
        makeItem({ id: '2', original_name: 'a.bin', size: 500 }),
        makeItem({ id: '3', original_name: 'big.bin', size: 2048 }),
        makeItem({ id: '4', original_name: 'tiny.bin', size: 10 }),
      ];
      const originalOrder = items.map((i) => i.id);

      expect(sortFiles(items, 'size', 'desc').map((f) => f.original_name)).toEqual([
        'big.bin',
        'a.bin',
        'b.bin',
        'tiny.bin',
      ]);
      expect(sortFiles(items, 'size', 'asc').map((f) => f.original_name)).toEqual([
        'tiny.bin',
        'a.bin',
        'b.bin',
        'big.bin',
      ]);
      expect(items.map((i) => i.id)).toEqual(originalOrder);
    });

    it('sorts files and folders by modified timestamp (falling back to created_at)', () => {
      const fOld = makeFolder({
        id: '1',
        original_name: 'Beta',
        updated_at: '',
        created_at: '2025-01-01T00:00:00Z',
      });
      const fNew = makeFolder({
        id: '2',
        original_name: 'Alpha',
        updated_at: '2026-06-01T00:00:00Z',
      });
      const fSameNew = makeFolder({
        id: '3',
        original_name: 'Gamma',
        updated_at: '2026-06-01T00:00:00Z',
      });

      expect(sortFolders([fOld, fSameNew, fNew], 'modified', 'desc').map((f) => f.original_name)).toEqual([
        'Alpha',
        'Gamma',
        'Beta',
      ]);
      // When sortKey is 'size', folders stay alphabetically ascending by name
      expect(sortFolders([fSameNew, fOld, fNew], 'size', 'desc').map((f) => f.original_name)).toEqual([
        'Alpha',
        'Beta',
        'Gamma',
      ]);
    });

    it('computes next sort direction defaults cleanly', () => {
      expect(computeNextSort('name', 'asc', 'name')).toEqual({ sortKey: 'name', sortDir: 'desc' });
      expect(computeNextSort('name', 'desc', 'name')).toEqual({ sortKey: 'name', sortDir: 'asc' });
      expect(computeNextSort('name', 'asc', 'modified')).toEqual({
        sortKey: 'modified',
        sortDir: 'desc',
      });
      expect(computeNextSort('modified', 'desc', 'size')).toEqual({
        sortKey: 'size',
        sortDir: 'desc',
      });
      expect(computeNextSort('size', 'desc', 'name')).toEqual({
        sortKey: 'name',
        sortDir: 'asc',
      });
    });
  });

  describe('classification, badges, and thumbnails', () => {
    it('classifies folders, E2EE files, audio, video, web images, and generic files', () => {
      expect(classifyFileVisualKind(makeFolder())).toBe('folder');
      expect(
        classifyFileVisualKind(makeItem({ is_e2ee: true, mime_type: 'image/png', original_name: 'secret.png' }))
      ).toBe('e2ee');
      expect(classifyFileVisualKind(makeItem({ mime_type: 'audio/mpeg', original_name: 'song.mp3' }))).toBe(
        'audio'
      );
      expect(classifyFileVisualKind(makeItem({ mime_type: 'video/mp4', original_name: 'clip.mp4' }))).toBe(
        'video'
      );
      expect(
        classifyFileVisualKind(makeItem({ mime_type: 'application/octet-stream', original_name: 'photo.WEBP' }))
      ).toBe('image');
      expect(classifyFileVisualKind(makeItem({ mime_type: 'application/pdf', original_name: 'doc.pdf' }))).toBe(
        'file'
      );
    });

    it('extracts normalized extensions and grid badges including special filenames', () => {
      expect(getFileExtension('archive.tar.gz')).toBe('gz');
      expect(getFileExtension('Dockerfile')).toBe('dockerfile');
      expect(getFileExtension('path/to/Makefile')).toBe('makefile');
      expect(getFileExtension('README')).toBe('');
      expect(getGridExtensionBadge('notes.md')).toBe('MD');
      expect(getGridExtensionBadge('README')).toBe('FILE');
    });

    it('gates stream image thumbnails by E2EE status, existing thumbnail, image type, and 10 MiB cap', () => {
      expect(
        shouldUseStreamImageThumbnail(
          makeItem({ original_name: 'pic.png', mime_type: 'image/png', size: 1024 })
        )
      ).toBe(true);
      expect(
        shouldUseStreamImageThumbnail(
          makeItem({ original_name: 'pic.png', mime_type: 'image/png', size: MAX_GRID_STREAM_THUMB_BYTES + 1 })
        )
      ).toBe(false);
      expect(
        shouldUseStreamImageThumbnail(
          makeItem({ original_name: 'pic.png', mime_type: 'image/png', size: 1024, has_thumbnail: true })
        )
      ).toBe(false);
      expect(
        shouldUseStreamImageThumbnail(
          makeItem({ original_name: 'pic.png', mime_type: 'image/png', size: 1024, is_e2ee: true })
        )
      ).toBe(false);
      expect(
        shouldUseStreamImageThumbnail(
          makeItem({ original_name: 'doc.pdf', mime_type: 'application/pdf', size: 1024 })
        )
      ).toBe(false);
    });

    it('detects folder items, valid IDs, and move/copy permissions', () => {
      const virtualFolder = makeFolder({ id: ZERO_UUID });
      const persistedFolder = makeFolder({ id: 'real-folder-id' });
      const e2eeFile = makeItem({ id: 'e2ee-id', is_e2ee: true });
      const normalFile = makeItem({ id: 'normal-id', is_e2ee: false });

      expect(isFolderItem(virtualFolder)).toBe(true);
      expect(hasValidId(virtualFolder)).toBe(false);
      expect(hasValidId(persistedFolder)).toBe(true);

      expect(canMoveOrCopyItem(virtualFolder, 'storage')).toBe(false);
      expect(canMoveOrCopyItem(normalFile, 'trash')).toBe(false);
      expect(canMoveOrCopyItem(e2eeFile, 'storage')).toBe(true);
      expect(canCopyItem(e2eeFile, 'storage')).toBe(false);
      expect(canCopyItem(normalFile, 'storage')).toBe(true);
    });
  });

  describe('selection, formatting, view mode, and context menu clamping', () => {
    it('toggles single items and expands Shift+click selection ranges in both directions', () => {
      const order = ['a', 'b', 'c', 'd', 'e'];
      const s1 = computeNextSelection(new Set(), 'b', order, null, false);
      expect(Array.from(s1)).toEqual(['b']);

      // Shift-click forward b -> d
      const s2 = computeNextSelection(s1, 'd', order, 'b', true);
      expect(Array.from(s2)).toEqual(['b', 'c', 'd']);

      // Shift-click backward d -> a
      const s3 = computeNextSelection(new Set(['d']), 'a', order, 'd', true);
      expect(Array.from(s3)).toEqual(['d', 'a', 'b', 'c']);

      // Clicking already selected without shift deselects
      const s4 = computeNextSelection(s2, 'c', order, 'd', false);
      expect(Array.from(s4)).toEqual(['b', 'd']);
    });

    it('formats dates, timestamps, summaries, download filenames, and move/copy labels', () => {
      expect(formatShortDate(undefined)).toBe('—');
      expect(formatShortDate('not-a-date')).toBe('—');
      expect(formatShortDate('2026-03-15T12:00:00Z')).toMatch(/Mar 15, 2026/);

      expect(getTimestamp(makeItem({ updated_at: '', created_at: '' }))).toBe(0);
      expect(getTimestamp(makeItem({ updated_at: 'bad', created_at: '' }))).toBe(0);
      expect(getTimestamp(makeItem({ updated_at: '2026-01-01T00:00:00Z' }))).toBe(
        Date.parse('2026-01-01T00:00:00Z')
      );

      expect(formatSummaryLabel(1, 0)).toBe('1 folder');
      expect(formatSummaryLabel(0, 1)).toBe('1 file');
      expect(formatSummaryLabel(2, 5)).toBe('2 folders · 5 files');

      expect(getDownloadFilename(makeItem({ original_name: 'secret.pdf', is_e2ee: true }))).toBe(
        'secret.pdf.0x40enc'
      );
      expect(
        getDownloadFilename(makeItem({ original_name: 'secret.pdf.0x40enc', is_e2ee: true }))
      ).toBe('secret.pdf.0x40enc');
      expect(getDownloadFilename(makeItem({ original_name: 'plain.pdf', is_e2ee: false }))).toBe(
        'plain.pdf'
      );

      expect(formatMoveCopyTargetLabel(['1'], 'notes.txt')).toBe('"notes.txt"');
      expect(formatMoveCopyTargetLabel(['1', '2'], 'notes.txt')).toBe('2 items');
      expect(formatMoveCopyTargetLabel(['1'])).toBe('1 item');
    });

    it('clamps floating context menu within viewport bounds and persists view mode', () => {
      expect(clampContextMenuPosition(1200, 900, 220, 300, 1280, 800, 8)).toEqual({
        left: 1052,
        top: 492,
      });
      expect(clampContextMenuPosition(-50, -10, 220, 300, 1280, 800, 8)).toEqual({
        left: 8,
        top: 8,
      });

      expect(readStoredViewMode()).toBe('list');
      writeStoredViewMode('grid');
      expect(localStorage.getItem(VIEW_MODE_STORAGE_KEY)).toBe('grid');
      expect(readStoredViewMode()).toBe('grid');
    });
  });
});
