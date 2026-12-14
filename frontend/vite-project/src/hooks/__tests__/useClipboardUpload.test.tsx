import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, render, waitFor } from '@testing-library/react';
import { useClipboardUpload } from '../useClipboardUpload';
import { fileService } from '../../services/fileService';
import type { FileUploadResponse } from '../../types/file';

const mockAddToast = vi.fn();

vi.mock('../../contexts/useToast', () => ({
  useToast: () => ({ addToast: mockAddToast }),
}));

vi.mock('../../services/fileService', () => ({
  fileService: {
    uploadFileSmart: vi.fn(),
  },
}));

function PasteHarness({ onUploaded }: { onUploaded: () => void }) {
  useClipboardUpload({ currentPath: '/Uploads/', onUploaded, enabled: true });
  return <div>Workspace</div>;
}

function dispatchPasteWithFile(file: File) {
  const event = new Event('paste', { bubbles: true, cancelable: true }) as ClipboardEvent;
  Object.defineProperty(event, 'clipboardData', {
    value: {
      items: [
        {
          kind: 'file',
          getAsFile: () => file,
        },
      ],
      files: [file],
    },
  });
  window.dispatchEvent(event);
  return event;
}

describe('useClipboardUpload concurrent paste lock', () => {
  beforeEach(() => {
    mockAddToast.mockReset();
    vi.mocked(fileService.uploadFileSmart).mockReset();
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('prevents duplicate concurrent Ctrl+V paste floods while an upload is in flight and unlocks afterwards', async () => {
    let resolveFirstUpload!: (file: FileUploadResponse) => void;
    vi.mocked(fileService.uploadFileSmart)
      .mockImplementationOnce(
        () =>
          new Promise<FileUploadResponse>((resolve) => {
            resolveFirstUpload = resolve;
          })
      )
      .mockResolvedValueOnce({
        id: 'f2',
        filename: 'second.png',
        original_name: 'second.png',
        size: 16,
        mime_type: 'image/png',
        sha256: 'b'.repeat(64),
        virtual_path: '/Uploads/',
        folder_name: 'Uploads',
        created_at: '2026-12-14T19:00:00Z',
      });

    const onUploaded = vi.fn();
    render(<PasteHarness onUploaded={onUploaded} />);

    const img1 = new File([new Uint8Array([1, 2, 3])], 'clip1.png', { type: 'image/png' });
    const img2 = new File([new Uint8Array([4, 5, 6])], 'clip2.png', { type: 'image/png' });

    // Rapid duplicate pastes while first upload is still in flight
    const ev1 = dispatchPasteWithFile(img1);
    const ev2 = dispatchPasteWithFile(img2);

    expect(ev1.defaultPrevented).toBe(true);
    expect(ev2.defaultPrevented).toBe(true);
    expect(fileService.uploadFileSmart).toHaveBeenCalledTimes(1);
    expect(mockAddToast).toHaveBeenCalledWith(
      'Clipboard upload already in progress',
      'info',
      undefined,
      2000
    );

    // Finish first upload -> lock releases and subsequent paste succeeds
    resolveFirstUpload({
      id: 'f1',
      filename: 'clip1.png',
      original_name: 'clip1.png',
      size: 3,
      mime_type: 'image/png',
      sha256: 'a'.repeat(64),
      virtual_path: '/Uploads/',
      folder_name: 'Uploads',
      created_at: '2026-12-14T19:00:00Z',
    });

    await waitFor(() => {
      expect(onUploaded).toHaveBeenCalledTimes(1);
    });

    dispatchPasteWithFile(img2);
    await waitFor(() => {
      expect(fileService.uploadFileSmart).toHaveBeenCalledTimes(2);
      expect(onUploaded).toHaveBeenCalledTimes(2);
    });
  });
});
