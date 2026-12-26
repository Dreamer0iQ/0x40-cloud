import '@testing-library/jest-dom/vitest';
import { createRef } from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import ManageFiles, { type ManageFilesHandle } from '../manageFiles';
import { fileService } from '../../../services/fileService';
import type { FileMetadata } from '../../../types/file';

const mockAddToast = vi.fn();

vi.mock('../../../contexts/useToast', () => ({
  useToast: () => ({ addToast: mockAddToast }),
}));

vi.mock('../../../services/fileService', () => ({
  fileService: {
    uploadFileSmart: vi.fn(),
    createFolder: vi.fn(),
    formatFileSize: (bytes: number) => `${bytes} B`,
    isAbortError: (err: unknown) => err instanceof DOMException && err.name === 'AbortError',
  },
}));

function makeFileList(files: File[]): FileList {
  const list: Record<number | string, unknown> = {
    length: files.length,
    item: (index: number) => files[index] ?? null,
    [Symbol.iterator]: function* () {
      for (const f of files) yield f;
    },
  };
  files.forEach((file, idx) => {
    list[idx] = file;
  });
  return list as unknown as FileList;
}

describe('ManageFiles concurrent drag-and-drop upload guard', () => {
  beforeEach(() => {
    mockAddToast.mockReset();
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('ignores concurrent drops while an upload is active, preserves AbortController, and shows a warning toast', async () => {
    const user = userEvent.setup();
    let capturedSignal: AbortSignal | undefined;
    let rejectFirstUpload!: (reason?: unknown) => void;

    vi.mocked(fileService.uploadFileSmart).mockImplementation(
      (_file, _onProgress, _virtualPath, _folderName, signal) => {
        capturedSignal = signal;
        return new Promise<FileMetadata>((_resolve, reject) => {
          rejectFirstUpload = reject;
          signal?.addEventListener('abort', () => {
            reject(new DOMException('Upload aborted', 'AbortError'));
          });
        });
      }
    );

    const ref = createRef<ManageFilesHandle>();
    render(
      <MemoryRouter initialEntries={['/storage']}>
        <ManageFiles ref={ref} currentPath="/" />
      </MemoryRouter>
    );

    const firstFile = new File(['alpha-payload'], 'first.bin', { type: 'application/octet-stream' });
    const secondFile = new File(['beta-payload'], 'second.bin', { type: 'application/octet-stream' });

    // Start first drop upload
    act(() => {
      ref.current?.handleDroppedFiles(makeFileList([firstFile]));
    });

    await waitFor(() => {
      expect(fileService.uploadFileSmart).toHaveBeenCalledTimes(1);
    });
    expect(await screen.findByText('first.bin')).toBeInTheDocument();
    expect(capturedSignal).toBeDefined();
    expect(capturedSignal?.aborted).toBe(false);

    // Concurrent drop via handleDroppedFiles MUST be ignored with warning toast
    act(() => {
      ref.current?.handleDroppedFiles(makeFileList([secondFile]));
    });

    expect(mockAddToast).toHaveBeenCalledWith(
      'An upload is already in progress. Wait for it to finish before dropping more files.',
      'warning'
    );
    expect(fileService.uploadFileSmart).toHaveBeenCalledTimes(1);
    expect(screen.queryByText('second.bin')).not.toBeInTheDocument();

    // Concurrent drop via handleDroppedDataTransfer MUST also be ignored without clobbering state
    mockAddToast.mockClear();
    const fakeDataTransfer = {
      files: makeFileList([secondFile]),
      items: [],
    } as unknown as DataTransfer;

    act(() => {
      ref.current?.handleDroppedDataTransfer(fakeDataTransfer);
    });

    expect(mockAddToast).toHaveBeenCalledWith(
      'An upload is already in progress. Wait for it to finish before dropping more files.',
      'warning'
    );
    expect(fileService.uploadFileSmart).toHaveBeenCalledTimes(1);

    // Verify accessible progressbar semantics while uploading
    const progressbar = screen.getByRole('progressbar', { name: /Upload progress for first\.bin/i });
    expect(progressbar).toHaveAttribute('aria-valuemin', '0');
    expect(progressbar).toHaveAttribute('aria-valuemax', '100');
    expect(progressbar).toHaveAttribute('aria-valuenow', '0');

    // Clicking Cancel still aborts the original first upload's AbortController cleanly
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    await waitFor(() => {
      expect(capturedSignal?.aborted).toBe(true);
    });

    // Cleanly settle if not already rejected
    rejectFirstUpload(new DOMException('Upload aborted', 'AbortError'));
  });

  it('releases upload lock and hides Cancel immediately on completion while tray clears', async () => {
    vi.mocked(fileService.uploadFileSmart).mockImplementation(async (file, onProgress) => {
      onProgress?.(100, { percent: 100, loadedBytes: file.size, totalBytes: file.size });
      return {
        id: `uploaded-${file.name}`,
        filename: file.name,
        original_name: file.name,
        size: file.size,
        mime_type: file.type,
        sha256: 'a'.repeat(64),
        virtual_path: '/',
        folder_name: '',
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      };
    });

    const ref = createRef<ManageFilesHandle>();
    render(
      <MemoryRouter initialEntries={['/storage']}>
        <ManageFiles ref={ref} currentPath="/" />
      </MemoryRouter>
    );

    const firstFile = new File(['one'], 'one.txt', { type: 'text/plain' });
    const secondFile = new File(['two'], 'two.txt', { type: 'text/plain' });

    act(() => {
      ref.current?.handleDroppedFiles(makeFileList([firstFile]));
    });

    await waitFor(() => {
      expect(fileService.uploadFileSmart).toHaveBeenCalledTimes(1);
      expect(screen.getByText('Upload complete')).toBeInTheDocument();
    });

    // Dead Cancel button must be gone immediately upon completion
    expect(screen.queryByRole('button', { name: 'Cancel' })).not.toBeInTheDocument();

    // Dropping a new file immediately (within the 900ms tray fade window) must succeed without lock warning
    act(() => {
      ref.current?.handleDroppedFiles(makeFileList([secondFile]));
    });

    await waitFor(() => {
      expect(fileService.uploadFileSmart).toHaveBeenCalledTimes(2);
    });
    expect(mockAddToast).not.toHaveBeenCalledWith(
      'An upload is already in progress. Wait for it to finish before dropping more files.',
      'warning'
    );
  });

  it('guards handleFolderNameConfirm against activeUploadRef when an upload starts while the New Folder modal is open', async () => {
    const user = userEvent.setup();
    let rejectActiveUpload!: (reason?: unknown) => void;

    vi.mocked(fileService.uploadFileSmart).mockImplementation(
      () =>
        new Promise<FileMetadata>((_resolve, reject) => {
          rejectActiveUpload = reject;
        })
    );
    vi.mocked(fileService.createFolder).mockResolvedValue({
      id: 'folder-1',
      filename: 'Reports',
      original_name: 'Reports',
      size: 0,
      mime_type: 'inode/directory',
      sha256: '',
      virtual_path: '/',
      folder_name: 'Reports',
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    });

    const ref = createRef<ManageFilesHandle>();
    render(
      <MemoryRouter initialEntries={['/storage']}>
        <ManageFiles ref={ref} currentPath="/" />
      </MemoryRouter>
    );

    // Open New Folder modal while idle
    await user.click(screen.getByRole('button', { name: /New Folder/i }));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();

    // Start a drop upload so activeUploadRef.current becomes true before user confirms the modal
    const activeFile = new File(['payload'], 'active.bin', { type: 'application/octet-stream' });
    act(() => {
      ref.current?.handleDroppedFiles(makeFileList([activeFile]));
    });
    await waitFor(() => {
      expect(fileService.uploadFileSmart).toHaveBeenCalledTimes(1);
    });

    // Confirming the folder modal while upload is active MUST bail out without calling createFolder
    await user.click(screen.getByRole('button', { name: 'Create' }));

    expect(fileService.createFolder).not.toHaveBeenCalled();
    expect(mockAddToast).toHaveBeenCalledWith(
      'An upload is already in progress. Wait for it to finish before dropping more files.',
      'warning'
    );

    rejectActiveUpload(new DOMException('Upload aborted', 'AbortError'));
  });

  it('aborts in-flight uploads on unmount and keeps failed items visible in the tray until dismissed', async () => {
    const user = userEvent.setup();
    let unmountSignal: AbortSignal | undefined;

    vi.mocked(fileService.uploadFileSmart).mockImplementationOnce(
      (_file, _onProgress, _virtualPath, _folderName, signal) => {
        unmountSignal = signal;
        return new Promise<FileMetadata>(() => {
          // stay pending until unmount aborts
        });
      }
    );

    const ref1 = createRef<ManageFilesHandle>();
    const { unmount } = render(
      <MemoryRouter initialEntries={['/storage']}>
        <ManageFiles ref={ref1} currentPath="/" />
      </MemoryRouter>
    );

    act(() => {
      ref1.current?.handleDroppedFiles(
        makeFileList([new File(['abc'], 'unmount-me.bin', { type: 'application/octet-stream' })])
      );
    });
    await waitFor(() => {
      expect(fileService.uploadFileSmart).toHaveBeenCalledTimes(1);
    });
    expect(unmountSignal?.aborted).toBe(false);
    unmount();
    expect(unmountSignal?.aborted).toBe(true);

    // Failed upload persists in error tray with message until Dismiss is clicked
    vi.mocked(fileService.uploadFileSmart).mockRejectedValueOnce({
      response: { status: 409, data: { error: 'path conflict with existing folder' } },
    });

    const ref2 = createRef<ManageFilesHandle>();
    render(
      <MemoryRouter initialEntries={['/storage']}>
        <ManageFiles ref={ref2} currentPath="/" />
      </MemoryRouter>
    );

    act(() => {
      ref2.current?.handleDroppedFiles(
        makeFileList([new File(['xyz'], 'docs', { type: 'text/plain' })])
      );
    });

    expect(await screen.findByText('Upload failed (1/1)')).toBeInTheDocument();
    expect(screen.getByText('path conflict with existing folder')).toBeInTheDocument();
    expect(screen.getByText('Failed')).toBeInTheDocument();

    const dismissBtn = screen.getByRole('button', { name: 'Dismiss' });
    await user.click(dismissBtn);
    await waitFor(() => {
      expect(screen.queryByText('Upload failed (1/1)')).not.toBeInTheDocument();
    });
  });
});
