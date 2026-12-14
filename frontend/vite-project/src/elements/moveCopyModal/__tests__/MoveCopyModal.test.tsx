import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MoveCopyModal } from '../MoveCopyModal';
import { fileService } from '../../../services/fileService';
import type { FileMetadata } from '../../../types/file';
import { expectNoAxeViolations } from '../../../testUtils/axeHelper';

vi.mock('../../../services/fileService', () => ({
  fileService: {
    getFilesByPath: vi.fn(),
  },
}));

function makeFolder(name: string, virtualPath: string): FileMetadata {
  return {
    id: `folder-${virtualPath}${name}`,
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

describe('MoveCopyModal keyboard tree navigation & accessibility', () => {
  beforeEach(() => {
    vi.mocked(fileService.getFilesByPath).mockImplementation(async (path = '/') => {
      if (path === '/') {
        return [makeFolder('Work', '/'), makeFolder('Archive', '/')];
      }
      if (path === '/Work/') {
        return [makeFolder('Q4', '/Work/')];
      }
      return [];
    });
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('supports full WAI-ARIA keyboard tree navigation (ArrowDown/Up/Right/Left, Enter/Space) and confirms target folder', async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    const onConfirm = vi.fn().mockResolvedValue(undefined);

    const { container } = render(
      <MoveCopyModal
        isOpen={true}
        mode="move"
        itemCount={1}
        itemLabel="report.pdf"
        currentPath="/"
        onClose={onClose}
        onConfirm={onConfirm}
      />
    );

    const workItem = await screen.findByRole('treeitem', { name: /Work/i });
    const archiveItem = screen.getByRole('treeitem', { name: /Archive/i });
    const homeItem = screen.getByRole('treeitem', { name: /Home/i });

    // Focus Home treeitem and walk down in alphabetical order: Home -> Archive -> Work -> back up -> back down
    homeItem.focus();
    expect(homeItem).toHaveFocus();

    fireEvent.keyDown(homeItem, { key: 'ArrowDown' });
    await waitFor(() => expect(archiveItem).toHaveFocus());

    fireEvent.keyDown(archiveItem, { key: 'ArrowDown' });
    await waitFor(() => expect(workItem).toHaveFocus());

    fireEvent.keyDown(workItem, { key: 'ArrowUp' });
    await waitFor(() => expect(archiveItem).toHaveFocus());

    fireEvent.keyDown(archiveItem, { key: 'ArrowDown' });
    await waitFor(() => expect(workItem).toHaveFocus());

    // ArrowRight on collapsed Work expands it and loads Q4 child
    fireEvent.keyDown(workItem, { key: 'ArrowRight' });
    const q4Item = await screen.findByRole('treeitem', { name: 'Q4' });
    expect(workItem).toHaveAttribute('aria-expanded', 'true');

    // Expanded child group MUST be owned by Work treeitem via aria-owns (WAI-ARIA 1.2 tree ownership)
    const ownedGroupId = workItem.getAttribute('aria-owns');
    expect(ownedGroupId).toBeTruthy();
    const childGroup = document.getElementById(ownedGroupId!);
    expect(childGroup).not.toBeNull();
    expect(childGroup).toHaveAttribute('role', 'group');
    expect(childGroup?.contains(q4Item)).toBe(true);
    // aria-labelledby keeps Work's accessible name clean ("Work", not "Work Q4")
    expect(workItem).toHaveAccessibleName('Work');

    await expectNoAxeViolations(container, { allowOutsideLandmark: true });

    // Second ArrowRight on expanded Work moves focus to first child Q4
    fireEvent.keyDown(workItem, { key: 'ArrowRight' });
    await waitFor(() => expect(q4Item).toHaveFocus());

    // Space selects Q4 as destination
    fireEvent.keyDown(q4Item, { key: ' ' });
    expect(q4Item).toHaveAttribute('aria-selected', 'true');

    // ArrowLeft from leaf Q4 moves focus back to parent Work
    fireEvent.keyDown(q4Item, { key: 'ArrowLeft' });
    await waitFor(() => expect(workItem).toHaveFocus());

    // ArrowLeft on expanded Work collapses it
    fireEvent.keyDown(workItem, { key: 'ArrowLeft' });
    await waitFor(() => {
      expect(workItem).toHaveAttribute('aria-expanded', 'false');
    });

    // Move back up to Archive; expanding empty folder omits aria-expanded once confirmed leaf
    fireEvent.keyDown(workItem, { key: 'ArrowUp' });
    await waitFor(() => expect(archiveItem).toHaveFocus());
    fireEvent.keyDown(archiveItem, { key: 'ArrowRight' });
    await waitFor(() => {
      expect(archiveItem).not.toHaveAttribute('aria-expanded');
    });

    // Select Archive using Enter and submit Move
    fireEvent.keyDown(archiveItem, { key: 'Enter' });
    expect(archiveItem).toHaveAttribute('aria-selected', 'true');

    await expectNoAxeViolations(container, { allowOutsideLandmark: true });

    const confirmBtn = screen.getByRole('button', { name: /Move here/i });
    expect(confirmBtn).toBeEnabled();
    await user.click(confirmBtn);

    await waitFor(() => {
      expect(onConfirm).toHaveBeenCalledWith('/Archive/');
    });
  });
});
