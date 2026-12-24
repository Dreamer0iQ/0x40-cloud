import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import SearchBar from '../searchbar';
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

vi.mock('../../../services/fileService', () => ({
  fileService: {
    searchFiles: vi.fn(),
    formatFileSize: vi.fn((bytes: number) => `${bytes} B`),
  },
}));

vi.mock('../../../contexts/useTheme', () => ({
  useTheme: () => ({ theme: 'dark', toggleTheme: vi.fn() }),
}));

vi.mock('../../../contexts/useAuth', () => ({
  useAuth: () => ({
    user: { id: 'u1', username: 'alice', email: 'alice@example.com', role: 'user' },
    logout: vi.fn(),
  }),
}));

describe('SearchBar ARIA combobox/listbox, stale loading guard, account menu keyboard nav & axe', () => {
  beforeEach(() => {
    mockNavigate.mockReset();
    vi.mocked(fileService.searchFiles).mockResolvedValue([
      {
        id: 'f-pdf',
        filename: 'quarterly-report.pdf',
        original_name: 'quarterly-report.pdf',
        size: 4096,
        mime_type: 'application/pdf',
        sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        virtual_path: '/Finance/',
        folder_name: '',
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
    ]);
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('keeps filter chips outside role="listbox", renders valid combobox options, and passes axe with zero violations', async () => {
    const user = userEvent.setup();

    const { container } = render(
      <MemoryRouter>
        <SearchBar />
      </MemoryRouter>
    );

    const combobox = screen.getByRole('combobox', {
      name: /Search files, folders, or quick actions/i,
    });
    await user.click(combobox);

    // Filter chips live in their own group OUTSIDE role="listbox"
    const listbox = await screen.findByRole('listbox');
    const pdfChip = screen.getByRole('button', { name: 'type:pdf' });
    expect(listbox.contains(pdfChip)).toBe(false);

    // Clicking a filter chip inserts token into query and preserves focus on combobox
    await user.click(pdfChip);
    expect(combobox).toHaveValue('type:pdf ');
    expect(combobox).toHaveFocus();

    // Debounced search returns matching file as role="option" inside listbox
    await waitFor(
      () => {
        expect(screen.getByText('quarterly-report.pdf')).toBeInTheDocument();
      },
      { timeout: 1500 }
    );

    const options = screen.getAllByRole('option');
    expect(options.length).toBeGreaterThan(0);
    for (const option of options) {
      expect(listbox.contains(option)).toBe(true);
    }

    await expectNoAxeViolations(container);
  });

  it('hides stale prior-query results, clears aria-activedescendant, and blocks Enter navigation while loading', async () => {
    const user = userEvent.setup();
    let resolveSecondQuery!: (files: FileMetadata[]) => void;

    vi.mocked(fileService.searchFiles)
      .mockResolvedValueOnce([
        {
          id: 'f-alpha',
          filename: 'alpha.pdf',
          original_name: 'alpha.pdf',
          size: 2048,
          mime_type: 'application/pdf',
          sha256: 'a'.repeat(64),
          virtual_path: '/Docs/',
          folder_name: '',
          created_at: '2026-01-01T00:00:00Z',
          updated_at: '2026-01-01T00:00:00Z',
        },
      ])
      .mockImplementationOnce(
        () =>
          new Promise<FileMetadata[]>((resolve) => {
            resolveSecondQuery = resolve;
          })
      );

    render(
      <MemoryRouter>
        <SearchBar />
      </MemoryRouter>
    );

    const combobox = screen.getByRole('combobox', {
      name: /Search files, folders, or quick actions/i,
    });

    await user.click(combobox);
    await user.type(combobox, 'alpha');

    expect(await screen.findByText('alpha.pdf', {}, { timeout: 1500 })).toBeInTheDocument();
    expect(combobox).toHaveAttribute('aria-activedescendant');

    // Type a new query -> immediately enters loading state; stale alpha.pdf and aria-activedescendant MUST clear
    await user.clear(combobox);
    await user.type(combobox, 'beta');

    expect(await screen.findByText(/Searching\.\.\./i)).toBeInTheDocument();
    expect(screen.queryByText('alpha.pdf')).not.toBeInTheDocument();
    expect(combobox).not.toHaveAttribute('aria-activedescendant');

    // Pressing Enter while loading MUST NOT open alpha.pdf from the previous query
    fireEvent.keyDown(combobox, { key: 'Enter' });
    expect(mockNavigate).not.toHaveBeenCalled();

    // Once the debounced second search triggers and resolves, beta.txt renders and Enter navigates to it
    await waitFor(
      () => {
        expect(resolveSecondQuery).toBeDefined();
      },
      { timeout: 1500 }
    );

    resolveSecondQuery([
      {
        id: 'f-beta',
        filename: 'beta.txt',
        original_name: 'beta.txt',
        size: 512,
        mime_type: 'text/plain',
        sha256: 'b'.repeat(64),
        virtual_path: '/Notes/',
        folder_name: '',
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
    ]);

    expect(await screen.findByText('beta.txt')).toBeInTheDocument();
    expect(combobox).toHaveAttribute('aria-activedescendant');

    fireEvent.keyDown(combobox, { key: 'Enter' });
    expect(mockNavigate).toHaveBeenCalledWith('/storage?path=%2FNotes%2F&preview=f-beta');
  });

  it('supports WAI-ARIA role="menu" keyboard navigation on the Account menu and restores trigger focus', async () => {
    const user = userEvent.setup();

    const { container } = render(
      <MemoryRouter>
        <SearchBar />
      </MemoryRouter>
    );

    const accountBtn = screen.getByRole('button', { name: 'alice' });
    await user.click(accountBtn);

    const menu = await screen.findByRole('menu', { name: 'Account menu' });
    const items = Array.from(menu.querySelectorAll<HTMLButtonElement>('[role="menuitem"]'));
    expect(items.length).toBeGreaterThanOrEqual(2);

    // Opening focuses the first menuitem
    await waitFor(() => expect(items[0]).toHaveFocus());

    fireEvent.keyDown(menu, { key: 'ArrowDown' });
    expect(items[1]).toHaveFocus();

    fireEvent.keyDown(menu, { key: 'End' });
    expect(items[items.length - 1]).toHaveFocus();

    fireEvent.keyDown(menu, { key: 'Home' });
    expect(items[0]).toHaveFocus();

    fireEvent.keyDown(menu, { key: 'ArrowUp' });
    expect(items[items.length - 1]).toHaveFocus();

    await expectNoAxeViolations(container);

    // Escape closes menu and restores focus to trigger
    fireEvent.keyDown(menu, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('menu', { name: 'Account menu' })).not.toBeInTheDocument();
    });
    expect(accountBtn).toHaveFocus();

    // ArrowDown on trigger opens menu and focuses first item; Tab closes and restores trigger focus
    fireEvent.keyDown(accountBtn, { key: 'ArrowDown' });
    const reopenedMenu = await screen.findByRole('menu', { name: 'Account menu' });
    const reopenedItems = Array.from(
      reopenedMenu.querySelectorAll<HTMLButtonElement>('[role="menuitem"]')
    );
    await waitFor(() => expect(reopenedItems[0]).toHaveFocus());

    fireEvent.keyDown(reopenedMenu, { key: 'Tab' });
    await waitFor(() => {
      expect(screen.queryByRole('menu', { name: 'Account menu' })).not.toBeInTheDocument();
    });
    expect(accountBtn).toHaveFocus();
  });

  it('closes Spotlight and returns focus cleanly to combobox when pressing Escape on a filter chip', async () => {
    const user = userEvent.setup();

    render(
      <MemoryRouter>
        <SearchBar />
      </MemoryRouter>
    );

    const combobox = screen.getByRole('combobox', {
      name: /Search files, folders, or quick actions/i,
    });
    await user.click(combobox);

    const pdfChip = await screen.findByRole('button', { name: 'type:pdf' });
    pdfChip.focus();
    expect(pdfChip).toHaveFocus();
    expect(combobox).toHaveAttribute('aria-expanded', 'true');

    fireEvent.keyDown(pdfChip, { key: 'Escape' });

    await waitFor(() => {
      expect(screen.queryByRole('listbox')).not.toBeInTheDocument();
    });
    expect(combobox).toHaveAttribute('aria-expanded', 'false');
    expect(combobox).toHaveFocus();
  });

  it('suppresses Cmd/Ctrl+K when a role="menu" is open and marks decorative kbd keycaps aria-hidden', async () => {
    const user = userEvent.setup();

    const { container } = render(
      <MemoryRouter>
        <SearchBar />
      </MemoryRouter>
    );

    const kbdClosed = container.querySelector('kbd');
    expect(kbdClosed).not.toBeNull();
    expect(kbdClosed).toHaveAttribute('aria-hidden', 'true');

    // Open Account menu (role="menu")
    await user.click(screen.getByRole('button', { name: 'alice' }));
    expect(await screen.findByRole('menu', { name: 'Account menu' })).toBeInTheDocument();

    // Pressing Ctrl+K while a menu is open must NOT open Spotlight or call preventDefault
    const ctrlK = new KeyboardEvent('keydown', {
      key: 'k',
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
    });
    window.dispatchEvent(ctrlK);
    expect(ctrlK.defaultPrevented).toBe(false);
    expect(screen.queryByRole('listbox')).not.toBeInTheDocument();

    // Close menu and verify Ctrl+K opens Spotlight with aria-hidden ESC keycap
    fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByRole('menu', { name: 'Account menu' })).not.toBeInTheDocument();
    });

    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    expect(await screen.findByRole('listbox')).toBeInTheDocument();
    const kbdOpen = container.querySelector('kbd');
    expect(kbdOpen).toHaveTextContent('ESC');
    expect(kbdOpen).toHaveAttribute('aria-hidden', 'true');
  });
});
