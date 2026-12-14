import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import SearchBar from '../../elements/searchBar/searchbar';
import FileList from '../../elements/fileList/fileList';
import { fileService } from '../../services/fileService';
import type { FileMetadata } from '../../types/file';
import { expectNoAxeViolations } from '../../testUtils/axeHelper';

const mockNavigate = vi.fn();

vi.mock('react-router-dom', async () => {
  const actual = await vi.importActual<typeof import('react-router-dom')>('react-router-dom');
  return {
    ...actual,
    useNavigate: () => mockNavigate,
  };
});

vi.mock('../../contexts/useTheme', () => ({
  useTheme: () => ({ theme: 'dark', toggleTheme: vi.fn() }),
}));

vi.mock('../../contexts/useAuth', () => ({
  useAuth: () => ({
    user: { id: 1, username: 'alice', email: 'alice@example.com', role: 'admin' },
    logout: vi.fn(),
  }),
}));

vi.mock('../../contexts/useToast', () => ({
  useToast: () => ({ addToast: vi.fn() }),
}));

vi.mock('../../contexts/confirmContext', () => ({
  useConfirm: () => vi.fn().mockResolvedValue(true),
}));

vi.mock('../../services/fileService', () => ({
  fileService: {
    getFilesByPath: vi.fn(),
    getStarredFiles: vi.fn(),
    getDeletedFiles: vi.fn(),
    searchFiles: vi.fn().mockResolvedValue([]),
    deleteFile: vi.fn().mockResolvedValue(undefined),
    batchAction: vi.fn().mockResolvedValue({ affected: 1 }),
    getFileUrl: vi.fn((id: string) => `/api/files/${id}/stream`),
    getDownloadUrl: vi.fn((id: string) => `/api/files/${id}/download`),
    formatFileSize: vi.fn((bytes: number) => `${bytes} B`),
    formatDate: vi.fn(() => 'Jan 1, 2026'),
    isAbortError: vi.fn((err: unknown) => err instanceof DOMException && err.name === 'AbortError'),
  },
}));

function makeFile(id: string, name: string): FileMetadata {
  return {
    id,
    filename: name,
    original_name: name,
    size: 1024,
    mime_type: 'text/plain',
    sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    virtual_path: '/',
    folder_name: '',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  };
}

describe('AppLayout keyboard isolation: SearchBar Account Menu vs FileList', () => {
  beforeEach(() => {
    window.localStorage.clear();
    mockNavigate.mockReset();
    vi.mocked(fileService.getFilesByPath).mockResolvedValue([
      makeFile('f1', 'alpha.txt'),
      makeFile('f2', 'beta.txt'),
      makeFile('f3', 'gamma.txt'),
    ]);
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('cycles ArrowDown/ArrowUp/Escape cleanly inside Account Menu without colliding with FileList focus or selection', async () => {
    const user = userEvent.setup();

    const { container } = render(
      <MemoryRouter initialEntries={['/storage']}>
        <SearchBar />
        <main>
          <FileList currentPath="/" mode="storage" />
        </main>
      </MemoryRouter>
    );

    await screen.findByText('alpha.txt');

    // Select alpha.txt in FileList first so we can verify Escape in Account Menu preserves FileList selection
    const alphaCheckbox = screen.getByRole('checkbox', { name: 'Select alpha.txt' });
    await user.click(alphaCheckbox);
    expect(alphaCheckbox).toBeChecked();

    const alphaRow = container.querySelector<HTMLElement>('[data-item-key="file:f1"]');
    const betaRow = container.querySelector<HTMLElement>('[data-item-key="file:f2"]');
    expect(alphaRow).not.toBeNull();
    expect(betaRow).not.toBeNull();

    // Open SearchBar Account Menu
    const accountTrigger = screen.getByRole('button', { name: 'alice' });
    await user.click(accountTrigger);

    const menu = await screen.findByRole('menu', { name: 'Account menu' });
    const items = Array.from(menu.querySelectorAll<HTMLButtonElement>('[role="menuitem"]'));
    expect(items.map((el) => el.textContent?.trim())).toEqual([
      'Settings',
      'Find duplicates',
      'Admin Console',
      'Log out',
    ]);

    // ARIA menu purity: account header (username/email) must live outside role="menu"
    expect(menu).not.toHaveTextContent('alice@example.com');
    expect(screen.getByText('alice@example.com')).toBeInTheDocument();
    for (const child of Array.from(menu.children)) {
      const role = child.getAttribute('role');
      expect(role === 'menuitem' || role === 'separator').toBe(true);
    }

    // First item receives initial focus
    await waitFor(() => expect(items[0]).toHaveFocus());

    // Advance through every menuitem via ArrowDown; FileList rows must NEVER steal focus
    await user.keyboard('{ArrowDown}');
    expect(items[1]).toHaveFocus();
    expect(alphaRow).not.toHaveFocus();
    expect(betaRow).not.toHaveFocus();

    await user.keyboard('{ArrowDown}');
    expect(items[2]).toHaveFocus();

    await user.keyboard('{ArrowDown}');
    expect(items[3]).toHaveFocus();

    // Wraps from last item back to first item
    await user.keyboard('{ArrowDown}');
    expect(items[0]).toHaveFocus();

    // ArrowUp wraps backwards to last item
    await user.keyboard('{ArrowUp}');
    expect(items[3]).toHaveFocus();

    await user.keyboard('{ArrowUp}');
    expect(items[2]).toHaveFocus();

    await expectNoAxeViolations(container);

    // Escape closes ONLY the Account Menu and restores trigger focus without clearing FileList selection
    await user.keyboard('{Escape}');
    await waitFor(() => {
      expect(screen.queryByRole('menu', { name: 'Account menu' })).not.toBeInTheDocument();
    });
    expect(accountTrigger).toHaveFocus();
    expect(alphaCheckbox).toBeChecked();
  });

  it('suppresses global Cmd/Ctrl+K search shortcut while a modal dialog or alertdialog is open', async () => {
    const { rerender } = render(
      <MemoryRouter initialEntries={['/storage']}>
        <SearchBar />
        <div role="dialog" aria-modal="true" aria-label="Active Modal">
          <button type="button">Modal Action</button>
        </div>
      </MemoryRouter>
    );

    const searchInput = screen.getByRole('combobox', {
      name: 'Search files, folders, or quick actions',
    });
    const modalBtn = screen.getByRole('button', { name: 'Modal Action' });
    modalBtn.focus();
    expect(modalBtn).toHaveFocus();

    const ctrlK = new KeyboardEvent('keydown', {
      key: 'k',
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
    });
    window.dispatchEvent(ctrlK);
    expect(ctrlK.defaultPrevented).toBe(false);
    expect(searchInput).toHaveAttribute('aria-expanded', 'false');
    expect(modalBtn).toHaveFocus();

    // Also suppressed while an alertdialog is open
    rerender(
      <MemoryRouter initialEntries={['/storage']}>
        <SearchBar />
        <div role="alertdialog" aria-modal="true" aria-label="Confirm Delete">
          <button type="button">Cancel</button>
        </div>
      </MemoryRouter>
    );
    const cancelBtn = screen.getByRole('button', { name: 'Cancel' });
    cancelBtn.focus();

    const metaK = new KeyboardEvent('keydown', {
      key: 'k',
      metaKey: true,
      bubbles: true,
      cancelable: true,
    });
    window.dispatchEvent(metaK);
    expect(metaK.defaultPrevented).toBe(false);
    expect(searchInput).toHaveAttribute('aria-expanded', 'false');
    expect(cancelBtn).toHaveFocus();

    // Once modal closes, Ctrl+K opens and focuses SearchBar again
    rerender(
      <MemoryRouter initialEntries={['/storage']}>
        <SearchBar />
      </MemoryRouter>
    );
    const openCtrlK = new KeyboardEvent('keydown', {
      key: 'k',
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
    });
    window.dispatchEvent(openCtrlK);
    expect(openCtrlK.defaultPrevented).toBe(true);
    await waitFor(() => {
      expect(searchInput).toHaveAttribute('aria-expanded', 'true');
      expect(searchInput).toHaveFocus();
    });
  });
});
