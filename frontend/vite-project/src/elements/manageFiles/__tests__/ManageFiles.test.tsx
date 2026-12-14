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

    // Clicking Cancel still aborts the original first upload's AbortController cleanly
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    await waitFor(() => {
      expect(capturedSignal?.aborted).toBe(true);
    });

    // Cleanly settle if not already rejected
    rejectFirstUpload(new DOMException('Upload aborted', 'AbortError'));
  });
});
