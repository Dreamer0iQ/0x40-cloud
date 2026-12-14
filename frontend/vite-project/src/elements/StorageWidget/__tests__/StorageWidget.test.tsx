import '@testing-library/jest-dom/vitest';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import StorageWidget from '../StorageWidget';
import { fileService } from '../../../services/fileService';
import { emitStorageChanged } from '../../../utils/storageEvents';
import type { StorageStats } from '../../../types/file';

vi.mock('../../../services/fileService', () => ({
  fileService: {
    getStorageStats: vi.fn(),
    formatFileSize: (bytes: number) => `${bytes} B`,
  },
}));

const MOCK_STATS: StorageStats = {
  total_used: 2048,
  limit: 1024 * 1024,
  image_size: 1024,
  video_size: 0,
  audio_size: 0,
  doc_size: 1024,
  other_size: 0,
  trash_size: 0,
  physical_total: 1024 * 1024 * 10,
  physical_free: 1024 * 1024 * 8,
  storage_backend: 'local',
};

describe('StorageWidget event & refreshTrigger deduplication', () => {
  beforeEach(() => {
    vi.mocked(fileService.getStorageStats).mockResolvedValue(MOCK_STATS);
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('deduplicates paired emitStorageChanged() + refreshTrigger increment into a single GET /files/storage call', async () => {
    const { rerender } = render(
      <MemoryRouter>
        <StorageWidget refreshTrigger={0} />
      </MemoryRouter>
    );

    expect(await screen.findByText('2048 B')).toBeInTheDocument();
    expect(fileService.getStorageStats).toHaveBeenCalledTimes(1);

    // Simulate Dashboard upload: emitStorageChanged() fires and parent bumps refreshTrigger together
    await act(async () => {
      emitStorageChanged();
      rerender(
        <MemoryRouter>
          <StorageWidget refreshTrigger={1} />
        </MemoryRouter>
      );
    });

    await waitFor(() => {
      expect(fileService.getStorageStats).toHaveBeenCalledTimes(2);
    });

    // Ensure no duplicate third call occurred
    await Promise.resolve();
    expect(fileService.getStorageStats).toHaveBeenCalledTimes(2);
  });
});
