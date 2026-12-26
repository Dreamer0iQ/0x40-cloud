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
const mockAddToast = vi.fn();

vi.mock('react-router-dom', async () => {
  const actual = await vi.importActual<typeof import('react-router-dom')>('react-router-dom');
  return {
    ...actual,
    useNavigate: () => mockNavigate,
  };
});

vi.mock('../../../contexts/useToast', () => ({
  useToast: () => ({ addToast: mockAddToast }),
}));

vi.mock('../../../contexts/confirmContext', () => ({
  useConfirm: () => vi.fn().mockResolvedValue(true),
}));

vi.mock('../../../services/fileService', () => ({
  fileService: {
    getFilesByPath: vi.fn(),
    getStarredFiles: vi.fn(),
    getDeletedFiles: vi.fn(),
    deleteFile: vi.fn().mockResolvedValue(undefined),
    restoreFile: vi.fn().mockResolvedValue(undefined),
    deleteFilePermanently: vi.fn().mockResolvedValue(undefined),
    batchAction: vi.fn().mockResolvedValue({ affected: 2 }),
    getFileUrl: vi.fn((id: string) => `/api/files/${id}/stream`),
    getDownloadUrl: vi.fn((id: string) => `/api/files/${id}/download`),
    formatFileSize: vi.fn((bytes: number) => `${bytes} B`),
    formatDate: vi.fn(() => 'Jan 1, 2026'),
    isAbortError: vi.fn((err: unknown) => err instanceof DOMException && err.name === 'AbortError'),
  },
}));

vi.mock('../FileListModals', async () => {
  const actual = await vi.importActual<typeof import('../FileListModals')>('../FileListModals');
  return {
    ...actual,
    default: ({ previewFile }: { previewFile: FileMetadata | null }) =>
      previewFile ? <div data-testid="mock-preview">{previewFile.original_name}</div> : null,
  };
});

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

function makeFile(
  id: string,
  name: string,
  virtualPath = '/',
  overrides: Partial<FileMetadata> = {}
): FileMetadata {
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
    ...overrides,
  };
}

describe('FileList unified DOM focus, roving tabIndex, batch Delete, ContextMenu nav, E2EE Copy & axe', () => {
  beforeEach(() => {
    window.localStorage.clear();
    mockNavigate.mockReset();
    vi.mocked(fileService.deleteFile).mockResolvedValue(undefined);
    vi.mocked(fileService.batchAction).mockResolvedValue({ affected: 2 });
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('uses roving tabIndex on table rows, moves DOM focus with ArrowDown/ArrowUp, activates Enter once, and passes axe in table and grid views', async () => {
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

    // Roving tabIndex: only the first row is in Tab order initially
    expect(docsRow).toHaveAttribute('tabindex', '0');
    expect(alphaRow).toHaveAttribute('tabindex', '-1');
    expect(betaRow).toHaveAttribute('tabindex', '-1');

    // ArrowDown starts at first item and moves real DOM focus + roving tabIndex
    await user.keyboard('{ArrowDown}');
    await waitFor(() => expect(docsRow).toHaveFocus());
    expect(docsRow).toHaveAttribute('tabindex', '0');
    expect(alphaRow).toHaveAttribute('tabindex', '-1');

    await user.keyboard('{ArrowDown}');
    await waitFor(() => expect(alphaRow).toHaveFocus());
    expect(docsRow).toHaveAttribute('tabindex', '-1');
    expect(alphaRow).toHaveAttribute('tabindex', '0');
    expect(betaRow).toHaveAttribute('tabindex', '-1');

    await user.keyboard('{ArrowDown}');
    await waitFor(() => expect(betaRow).toHaveFocus());
    expect(alphaRow).toHaveAttribute('tabindex', '-1');
    expect(betaRow).toHaveAttribute('tabindex', '0');

    await user.keyboard('{ArrowUp}');
    await waitFor(() => expect(alphaRow).toHaveFocus());
    expect(alphaRow).toHaveAttribute('tabindex', '0');
    expect(betaRow).toHaveAttribute('tabindex', '-1');

    // Focusing Docs syncs focusedKey, and pressing Enter opens Docs ONCE (no stale alpha open, no double navigate)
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

  it('prioritizes selected batch on Delete/Backspace when focus is on a checkbox or on a focused row', async () => {
    const user = userEvent.setup();
    vi.mocked(fileService.getFilesByPath).mockResolvedValue([
      makeFile('f1', 'alpha.txt'),
      makeFile('f2', 'beta.txt'),
      makeFile('f3', 'gamma.txt'),
    ]);

    const { container } = render(
      <MemoryRouter>
        <main>
          <FileList currentPath="/" mode="storage" />
        </main>
      </MemoryRouter>
    );

    await screen.findByText('alpha.txt');

    const cb1 = screen.getByRole('checkbox', { name: 'Select alpha.txt' });
    const cb2 = screen.getByRole('checkbox', { name: 'Select beta.txt' });

    await user.click(cb1);
    await user.click(cb2);

    // Focus stays on the second row's selection checkbox; Delete must batch-delete BOTH checked items
    expect(cb2).toHaveFocus();
    fireEvent.keyDown(cb2, { key: 'Delete' });

    await waitFor(() => {
      expect(fileService.batchAction).toHaveBeenCalledTimes(1);
    });
    expect(fileService.batchAction).toHaveBeenCalledWith(
      'delete',
      expect.arrayContaining(['f1', 'f2'])
    );
    expect(vi.mocked(fileService.batchAction).mock.calls[0][1]).toHaveLength(2);
    expect(fileService.deleteFile).not.toHaveBeenCalled();

    // Now re-select two items, move DOM focus to a DIFFERENT row (gamma.txt), and press Backspace:
    // batch selection STILL takes precedence over focusedItem!
    vi.mocked(fileService.batchAction).mockClear();
    const cb1Again = screen.getByRole('checkbox', { name: 'Select alpha.txt' });
    const cb2Again = screen.getByRole('checkbox', { name: 'Select beta.txt' });
    await user.click(cb1Again);
    await user.click(cb2Again);

    const gammaRow = container.querySelector<HTMLElement>('[data-item-key="file:f3"]');
    expect(gammaRow).not.toBeNull();
    gammaRow!.focus();
    fireEvent.keyDown(gammaRow!, { key: 'Backspace' });

    await waitFor(() => {
      expect(fileService.batchAction).toHaveBeenCalledTimes(1);
    });
    expect(fileService.batchAction).toHaveBeenCalledWith(
      'delete',
      expect.arrayContaining(['f1', 'f2'])
    );
    expect(vi.mocked(fileService.batchAction).mock.calls[0][1]).toHaveLength(2);
    expect(fileService.deleteFile).not.toHaveBeenCalled();
  });

  it('supports WAI-ARIA role="menu" keyboard focus management in FileListContextMenu and restores trigger focus', async () => {
    const user = userEvent.setup();
    vi.mocked(fileService.getFilesByPath).mockResolvedValue([makeFile('f1', 'alpha.txt')]);

    const { container } = render(
      <MemoryRouter>
        <main>
          <FileList currentPath="/" mode="storage" />
        </main>
      </MemoryRouter>
    );

    await screen.findByText('alpha.txt');

    const moreBtn = screen.getByRole('button', { name: 'More actions for alpha.txt' });
    await user.click(moreBtn);

    const menu = await screen.findByRole('menu', { name: /Actions for alpha\.txt/i });
    const items = Array.from(menu.querySelectorAll<HTMLButtonElement>('[role="menuitem"]'));
    expect(items.length).toBeGreaterThan(2);

    // Opening focuses first menuitem automatically
    await waitFor(() => expect(items[0]).toHaveFocus());

    // ArrowDown / End / Home / ArrowUp rove focus across menuitems
    fireEvent.keyDown(menu, { key: 'ArrowDown' });
    expect(items[1]).toHaveFocus();

    fireEvent.keyDown(menu, { key: 'End' });
    expect(items[items.length - 1]).toHaveFocus();

    fireEvent.keyDown(menu, { key: 'Home' });
    expect(items[0]).toHaveFocus();

    fireEvent.keyDown(menu, { key: 'ArrowUp' });
    expect(items[items.length - 1]).toHaveFocus();

    await expectNoAxeViolations(container);

    // Escape closes menu and restores focus to trigger button
    fireEvent.keyDown(menu, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('menu')).not.toBeInTheDocument();
    });
    expect(moreBtn).toHaveFocus();

    // Re-open and verify Tab also closes menu and restores focus
    await user.click(moreBtn);
    const reopenedMenu = await screen.findByRole('menu', { name: /Actions for alpha\.txt/i });
    fireEvent.keyDown(reopenedMenu, { key: 'Tab' });
    await waitFor(() => {
      expect(screen.queryByRole('menu')).not.toBeInTheDocument();
    });
    expect(moreBtn).toHaveFocus();
  });

  it('disables batch Copy when all selected items are E2EE and enables it once a standard file is included', async () => {
    const user = userEvent.setup();
    vi.mocked(fileService.getFilesByPath).mockResolvedValue([
      makeFile('e1', 'secret.pq', '/', { is_e2ee: true }),
      makeFile('f1', 'plain.txt', '/', { is_e2ee: false }),
    ]);

    render(
      <MemoryRouter>
        <main>
          <FileList currentPath="/" mode="storage" />
        </main>
      </MemoryRouter>
    );

    await screen.findByText('secret.pq');

    const e2eeCb = screen.getByRole('checkbox', { name: 'Select secret.pq' });
    const plainCb = screen.getByRole('checkbox', { name: 'Select plain.txt' });

    await user.click(e2eeCb);

    const copyBtn = await screen.findByRole('button', { name: /Copy/i });
    expect(copyBtn).toBeDisabled();

    await user.click(plainCb);
    expect(copyBtn).toBeEnabled();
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

  it('suppresses FileList keyboard shortcuts when a role="listbox" (Spotlight dropdown) is open', async () => {
    vi.mocked(fileService.getFilesByPath).mockResolvedValue([makeFile('f1', 'alpha.txt')]);

    const { container } = render(
      <MemoryRouter>
        <main>
          <div role="listbox" aria-label="Spotlight results">
            <div role="option" aria-selected="false">
              Result
            </div>
          </div>
          <FileList currentPath="/" mode="storage" />
        </main>
      </MemoryRouter>
    );

    await screen.findByText('alpha.txt');
    const alphaRow = container.querySelector<HTMLElement>('[data-item-key="file:f1"]');
    expect(alphaRow).not.toBeNull();

    const arrowEvent = new KeyboardEvent('keydown', {
      key: 'ArrowDown',
      bubbles: true,
      cancelable: true,
    });
    window.dispatchEvent(arrowEvent);
    expect(arrowEvent.defaultPrevented).toBe(false);
    expect(alphaRow).not.toHaveFocus();
  });

  it('renders Restore and Delete Permanently on trashed folders without navigating to /storage and surfaces 409 error toasts', async () => {
    const user = userEvent.setup();
    const trashedFolder = makeFolder('Project', '/');
    trashedFolder.id = 'folder-trash-1';

    vi.mocked(fileService.getDeletedFiles).mockResolvedValue([trashedFolder]);
    vi.mocked(fileService.restoreFile).mockRejectedValueOnce({
      response: {
        status: 409,
        data: { error: 'path conflicts with an existing file or folder: "Project"' },
      },
    });

    const { container } = render(
      <MemoryRouter>
        <main>
          <FileList currentPath="/" mode="trash" />
        </main>
      </MemoryRouter>
    );

    const folderText = await screen.findByText('Project');
    await user.click(folderText);
    const folderRow = container.querySelector<HTMLElement>('[data-item-key="folder:/Project/"]');
    expect(folderRow).not.toBeNull();
    fireEvent.keyDown(folderRow!, { key: 'Enter' });

    expect(mockNavigate).not.toHaveBeenCalled();

    const restoreBtn = screen.getByRole('button', { name: 'Restore Project' });
    const deleteBtn = screen.getByRole('button', { name: 'Delete Project permanently' });
    expect(restoreBtn).toBeInTheDocument();
    expect(deleteBtn).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /favorites/i })).not.toBeInTheDocument();

    await user.click(restoreBtn);
    await waitFor(() => {
      expect(mockAddToast).toHaveBeenCalledWith(
        'path conflicts with an existing file or folder: "Project"',
        'error'
      );
    });

    await user.click(deleteBtn);
    await waitFor(() => {
      expect(fileService.deleteFilePermanently).toHaveBeenCalledWith('folder-trash-1');
    });
  });
});
