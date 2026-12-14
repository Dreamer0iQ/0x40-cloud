import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { FileInspector } from '../../elements/fileInspector/FileInspector';
import { ToastProvider } from '../../contexts/toastContext';
import { fileService } from '../../services/fileService';
import type { FileMetadata } from '../../types/file';

function makeFile(overrides: Partial<FileMetadata> = {}): FileMetadata {
  return {
    id: 'file-1',
    filename: 'stored-1',
    original_name: 'report.pdf',
    virtual_path: '/Docs/',
    folder_name: 'Docs',
    mime_type: 'application/pdf',
    size: 4096,
    sha256: 'b'.repeat(64),
    is_starred: false,
    is_e2ee: false,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-02T00:00:00Z',
    ...overrides,
  };
}

describe('FileInspector component tests', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('shows "Delete Permanently" when isTrash is true and "Move to Trash" otherwise', async () => {
    const user = userEvent.setup();
    vi.spyOn(fileService, 'listVersions').mockResolvedValue({
      file_id: 'file-1',
      current: {
        original_name: 'report.pdf',
        size: 4096,
        sha256: 'b'.repeat(64),
        mime_type: 'application/pdf',
        updated_at: '2026-01-02T00:00:00Z',
      },
      versions: [],
    });

    const onDelete = vi.fn();
    const file = makeFile();

    const { rerender } = render(
      <ToastProvider>
        <FileInspector file={file} onClose={vi.fn()} onDelete={onDelete} isTrash={true} />
      </ToastProvider>
    );

    const permanentDeleteBtn = screen.getByRole('button', { name: 'Delete Permanently' });
    expect(permanentDeleteBtn).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Move to Trash' })).not.toBeInTheDocument();

    await user.click(permanentDeleteBtn);
    expect(onDelete).toHaveBeenCalledWith(file);

    rerender(
      <ToastProvider>
        <FileInspector file={file} onClose={vi.fn()} onDelete={onDelete} isTrash={false} />
      </ToastProvider>
    );

    expect(screen.getByRole('button', { name: 'Move to Trash' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete Permanently' })).not.toBeInTheDocument();
  });

  it('suppresses Escape closing when hasActiveModal is true and closes on Escape when false', () => {
    vi.spyOn(fileService, 'listVersions').mockResolvedValue({
      file_id: 'file-1',
      current: {
        original_name: 'report.pdf',
        size: 4096,
        sha256: 'b'.repeat(64),
        mime_type: 'application/pdf',
        updated_at: '2026-01-02T00:00:00Z',
      },
      versions: [],
    });

    const onClose = vi.fn();
    const file = makeFile();

    const { rerender } = render(
      <ToastProvider>
        <FileInspector file={file} onClose={onClose} hasActiveModal={true} />
      </ToastProvider>
    );

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).not.toHaveBeenCalled();

    rerender(
      <ToastProvider>
        <FileInspector file={file} onClose={onClose} hasActiveModal={false} />
      </ToastProvider>
    );

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('displays a 2-arg POSIX-quoted 0x40 decrypt command for E2EE files', () => {
    const e2eeFile = makeFile({
      original_name: 'secret notes.txt.0x40enc',
      is_e2ee: true,
      object_key: 'u1/secret-obj',
      pq_key_fingerprint: 'fp-abcd',
    });

    render(
      <ToastProvider>
        <FileInspector file={e2eeFile} onClose={vi.fn()} />
      </ToastProvider>
    );

    expect(
      screen.getByText(
        "0x40 decrypt --key 'recovery-kit.txt' --object-key 'u1/secret-obj' 'secret notes.txt.0x40enc' 'secret notes.txt'"
      )
    ).toBeInTheDocument();
  });

  it('ignores Escape when a menu or dialog is open in the DOM or when event is defaultPrevented', () => {
    vi.spyOn(fileService, 'listVersions').mockResolvedValue({
      file_id: 'file-1',
      current: {
        original_name: 'report.pdf',
        size: 4096,
        sha256: 'b'.repeat(64),
        mime_type: 'application/pdf',
        updated_at: '2026-01-02T00:00:00Z',
      },
      versions: [],
    });

    const onClose = vi.fn();
    const file = makeFile();

    const { rerender } = render(
      <ToastProvider>
        <div role="menu" aria-label="Context menu">
          <button type="button" role="menuitem">
            Open
          </button>
        </div>
        <FileInspector file={file} onClose={onClose} hasActiveModal={false} />
      </ToastProvider>
    );

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).not.toHaveBeenCalled();

    rerender(
      <ToastProvider>
        <FileInspector file={file} onClose={onClose} hasActiveModal={false} />
      </ToastProvider>
    );

    const preventedEsc = new KeyboardEvent('keydown', {
      key: 'Escape',
      bubbles: true,
      cancelable: true,
    });
    preventedEsc.preventDefault();
    window.dispatchEvent(preventedEsc);
    expect(onClose).not.toHaveBeenCalled();
  });
});
