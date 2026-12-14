import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import FileList from '../fileList';
import { fileService } from '../../../services/fileService';
import type { FileMetadata } from '../../../types/file';
import { expectNoAxeViolations } from '../../../testUtils/axeHelper';

const mockNavigate = vi.fn();

vi.mock('react-router-dom', async () => {
  const actual = await vi.importActual<typeof import('react-router-dom')>('react-router-dom');
  return {
    ...actual,
    useNavigate: () => mockNavigate,
  };
});

vi.mock('../../../contexts/useToast', () => ({
  useToast: () => ({ addToast: vi.fn() }),
}));

vi.mock('../../../contexts/confirmContext', () => ({
  useConfirm: () => vi.fn().mockResolvedValue(true),
}));

vi.mock('../../../services/fileService', () => ({
  fileService: {
    getFilesByPath: vi.fn(),
    getStarredFiles: vi.fn(),
    getDeletedFiles: vi.fn(),
    getFileUrl: vi.fn((id: string) => `/api/files/${id}/stream`),
    getDownloadUrl: vi.fn((id: string) => `/api/files/${id}/download`),
    formatFileSize: vi.fn((bytes: number) => `${bytes} B`),
    formatDate: vi.fn(() => 'Jan 1, 2026'),
    isAbortError: vi.fn((err: unknown) => err instanceof DOMException && err.name === 'AbortError'),
  },
}));

vi.mock('../FileListModals', () => ({
  default: ({ previewFile }: { previewFile: FileMetadata | null }) =>
    previewFile ? <div data-testid="mock-preview">{previewFile.original_name}</div> : null,
  FileListBatchBar: () => null,
}));

function makeFolder(name: string, virtualPath = '/'): FileMetadata {
  return {
    id: '',
    filename: name,
    original_name: name,
    size: 0,
    mime_type: 'inode/directory',
    sha256: '',
    virtual_path: virtualPath,
    folder_name: name,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  };
}

function makeFile(id: string, name: string, virtualPath = '/'): FileMetadata {
  return {
    id,
    filename: name,
    original_name: name,
    size: 1024,
    mime_type: 'text/plain',
    sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    virtual_path: virtualPath,
    folder_name: '',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  };
}

describe('FileList unified DOM focus, single Enter activation, race guard & axe', () => {
  beforeEach(() => {
    window.localStorage.clear();
    mockNavigate.mockReset();
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('moves DOM focus with ArrowDown/ArrowUp, syncs Tab focus, activates Enter once without double-fire, and passes axe in table and grid views', async () => {
    const user = userEvent.setup();
    vi.mocked(fileService.getFilesByPath).mockResolvedValue([
      makeFolder('Docs'),
      makeFile('f1', 'alpha.txt'),
      makeFile('f2', 'beta.txt'),
    ]);

    const { container } = render(
      <MemoryRouter>
        <main>
          <FileList currentPath="/" mode="storage" />
        </main>
      </MemoryRouter>
    );

    await screen.findByText('alpha.txt');

    const docsRow = container.querySelector<HTMLElement>('[data-item-key="folder:/Docs/"]');
    const alphaRow = container.querySelector<HTMLElement>('[data-item-key="file:f1"]');
    const betaRow = container.querySelector<HTMLElement>('[data-item-key="file:f2"]');

    expect(docsRow).not.toBeNull();
    expect(alphaRow).not.toBeNull();
    expect(betaRow).not.toBeNull();

    // ArrowDown starts at first item and moves real DOM focus
    fireEvent.keyDown(window, { key: 'ArrowDown' });
    await waitFor(() => expect(docsRow).toHaveFocus());

    fireEvent.keyDown(window, { key: 'ArrowDown' });
    await waitFor(() => expect(alphaRow).toHaveFocus());

    fireEvent.keyDown(window, { key: 'ArrowDown' });
    await waitFor(() => expect(betaRow).toHaveFocus());

    fireEvent.keyDown(window, { key: 'ArrowUp' });
    await waitFor(() => expect(alphaRow).toHaveFocus());

    // Tabbing / directly focusing Docs syncs focusedKey, and pressing Enter opens Docs ONCE (no stale alpha open, no double navigate)
    docsRow!.focus();
    fireEvent.keyDown(docsRow!, { key: 'Enter' });

    await waitFor(() => {
      expect(mockNavigate).toHaveBeenCalledTimes(1);
      expect(mockNavigate).toHaveBeenCalledWith('/storage?path=%2FDocs%2F');
    });
    expect(screen.queryByTestId('mock-preview')).not.toBeInTheDocument();

    // Verify zero axe violations in table view
    await expectNoAxeViolations(container);

    // Switch to Grid view and verify accessible card triggers + zero axe violations
    await user.click(screen.getByRole('button', { name: 'Grid view' }));
    const alphaGridTrigger = await waitFor(() => {
      const el = container.querySelector<HTMLButtonElement>('button[data-item-key="file:f1"]');
      expect(el).not.toBeNull();
      return el!;
    });

    await expectNoAxeViolations(container);

    // Pressing Enter on grid card activates preview cleanly without bubbling to window double-fire
    alphaGridTrigger.focus();
    fireEvent.keyDown(alphaGridTrigger, { key: 'Enter' });
    expect(await screen.findByTestId('mock-preview')).toHaveTextContent('alpha.txt');
    expect(mockNavigate).toHaveBeenCalledTimes(1);
  });

  it('aborts stale requests and ignores late out-of-order responses when currentPath changes rapidly', async () => {
    let resolveRoot!: (items: FileMetadata[]) => void;
    let resolveWork!: (items: FileMetadata[]) => void;
    const signals: Array<AbortSignal | undefined> = [];

    vi.mocked(fileService.getFilesByPath).mockImplementation((path = '/', signal?: AbortSignal) => {
      signals.push(signal);
      if (path === '/') {
        return new Promise<FileMetadata[]>((res) => {
          resolveRoot = res;
        });
      }
      return new Promise<FileMetadata[]>((res) => {
        resolveWork = res;
      });
    });

    const { rerender } = render(
      <MemoryRouter>
        <FileList currentPath="/" mode="storage" />
      </MemoryRouter>
    );

    // Immediately switch path before "/" resolves
    rerender(
      <MemoryRouter>
        <FileList currentPath="/Work/" mode="storage" />
      </MemoryRouter>
    );

    expect(signals).toHaveLength(2);
    expect(signals[0]?.aborted).toBe(true);
    expect(signals[1]?.aborted).toBe(false);

    // Newer "/Work/" resolves first
    resolveWork([makeFile('w1', 'work-spec.md', '/Work/')]);
    expect(await screen.findByText('work-spec.md')).toBeInTheDocument();

    // Stale "/" resolves late — MUST NOT overwrite "/Work/" items
    resolveRoot([makeFile('r1', 'stale-root.txt', '/')]);
    await Promise.resolve();
    await Promise.resolve();

    expect(screen.getByText('work-spec.md')).toBeInTheDocument();
    expect(screen.queryByText('stale-root.txt')).not.toBeInTheDocument();
  });
});
