import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import SearchBar from '../searchbar';
import { fileService } from '../../../services/fileService';
import { expectNoAxeViolations } from '../../../testUtils/axeHelper';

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

describe('SearchBar ARIA combobox/listbox structure & axe', () => {
  beforeEach(() => {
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
});
